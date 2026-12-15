//! A phone's native mail (designs/offline-tasks.md §1 and §7.3; host-work-v1
//! §11.5, "Native envelopes"): the `atem-native-envelope` a native member
//! seals to a host's `host_enc_key` and puts into that host's native mailbox
//! at the Station, so a task (or a cancel, an interrupt or a complete of
//! one) reaches the host while it is offline. A host announces
//! `host.native_mail` and reads that mailbox only when it takes such mail.
//!
//! Phone role, in shipped packages:
//!
//! - **Seal**: `native_mail_seal_task` and `native_mail_seal_stop` build the
//!   object from what the phone chooses (`NativeMailData`: this device, the
//!   host and the times) and its own verified device list (`log`): the
//!   account, the pin, the head signed at and the recipient (the host's
//!   newest `add_host` generation and the current `host_enc_key` for it),
//!   never from the app. The object's id is minted by the core (a fresh
//!   UUID v4), never the app's, so it can be no id the plaintext names. A
//!   task's plaintext is padded so its object is over 4 KiB, a stop's never
//!   (the Station's reserve for objects of at most 4 KiB stays free for a
//!   cancel, an interrupt and a complete whose result is small). The
//!   provider signs with
//!   the device's `auth_key` under purpose `NativeMail` (R9.6 rule 3's
//!   routine class). Refused before anything is signed, `Invalid{malformed}`
//!   whose `detail` names the reason: a host the list says can't take
//!   offline tasks (`unknown_host`, `host_removed`, `no_host_enc_key`), a
//!   device that doesn't hold `control` at the list's head
//!   (`native_mail_standing`'s reasons), a key other than the one the list
//!   pins for the device (`auth_key_mismatch`), times no host takes
//!   (`times`), a plaintext the host would refuse (`plaintext_mismatch`,
//!   `attachments_not_allowed`, `invalid_task`, a stop's ids); and an
//!   object over its bound, `too_large`. They return the object's id and
//!   wire JSON (`NativeMailObject`): what the phone keeps and puts again,
//!   byte for byte; a resend never seals again.
//! - **Put**: `mailbox::relay_mailbox_put` makes the `mailbox_put` frame
//!   (the HTTPS body, §2.2) with a fresh `request_id` per put;
//!   `relay_mailbox_decode_to_host` reads the answer and
//!   `relay_mailbox_answers` matches it.
//! - **Ask**: `native_mail_recipient` (whether a host can take offline
//!   tasks, and the generation and key id it would be sealed to) and
//!   `native_mail_standing` (whether this device may send them).
//!
//! Host role only (feature `host`, never in an app build):
//! `open_native_envelope`, the receiver's checks 1 to 6, for the
//! conformance suites. Known-answer vectors only (feature `test-vectors`):
//! `seal_native_envelope_with_ikm`, which seals given fields with a given
//! ephemeral.
#[cfg(feature = "uniffi")]
use std::sync::Arc;

use atem_client::canonical::{Numbers, jcs, parse_strict};
use atem_client::host_mail::MAX_MAIL_OBJECT_BYTES;
use atem_client::host_mail::native::{self, NativePlain, NativeSend};
use atem_client::provider::{KeyId, KeyProvider};
use atem_client::{Error, Result as CoreResult};
use serde_json::{Value, json};

use crate::encoding::safe_int;
use crate::error::Result;
use crate::log::{MembershipLog, object_json};
use crate::mailbox::MailHostData;

record! {
    /// What a phone chooses for a native envelope; everything else comes
    /// from its own verified device list.
    pub struct NativeMailData {
        /// This device's `device_id`: a native member holding `control` at
        /// the list's head (the sender, `member:<device_id>`).
        pub device_id: String,
        /// The host to send to (`host_id`). Its newest generation and the
        /// key to seal to are the list's.
        pub host_id: String,
        pub created_at: u64,
        /// At most 24 h after `created_at`; a task's own `expires_at` must
        /// be this.
        pub expires_at: u64,
    }
}

record! {
    /// A sealed native envelope: its `id` (the body's, a fresh UUID v4 the
    /// core minted: the Station's key with the device, and what
    /// `mailbox_stored` and `mailbox_put_refused` echo) and its wire JSON
    /// (canonical).
    pub struct NativeMailObject {
        pub id: String,
        pub object_json: String,
    }
}

data_enum! {
    /// A stop of a task this phone sent (§1.5): the plaintexts other than a
    /// task. Each names the task by its `task_id` (a UUID v4), never the
    /// object's id.
    pub enum NativeStopData {
        /// `work_cancel`: the task, if it hasn't started.
        Cancel { task_id: String },
        /// `work_interrupt`: stop the task's running turn. With
        /// `rollback_task_id` (a fresh UUID v4 other than `task_id`), stop
        /// and roll back: the host queues a rollback task of that id to the
        /// same session, behind the stopped turn (owner decision
        /// 2026-12-15, for Astation's agreement).
        Interrupt {
            task_id: String,
            rollback_task_id: Option<String>,
        },
        /// `work_complete`, with `result_json`, a `memory` or `vault`
        /// snapshot (`{kind, id, version, digest, text}`).
        Complete { task_id: String, result_json: String },
    }
}

data_enum! {
    /// Whether a host can take offline tasks from this phone's list
    /// (`native_mail_recipient`).
    pub enum NativeRecipientInfo {
        /// It can: an object to it is sealed at `host.host_trust_gen`, its
        /// newest generation, to its current key `enc_kid` (16 hex).
        Recipient { host: MailHostData, enc_kid: String },
        /// It can't: `unknown_host`, `host_removed`, or `no_host_enc_key`
        /// (the list holds no key for its newest generation; the phone says
        /// so).
        NoRecipient { reason: String },
    }
}

#[cfg(feature = "host")]
record! {
    /// What a closed record of a refused task needs (offline-tasks.md
    /// §3.4): the task's ids as read (UUID v4s) and the body's
    /// `expires_at`, never the task that failed its checks.
    pub struct NativeClosedData {
        pub task_id: String,
        pub workflow_id: String,
        pub expires_at: u64,
    }
}

#[cfg(feature = "host")]
data_enum! {
    /// The receiver's verdict on a native envelope (host role).
    pub enum NativeVerdictInfo {
        /// Checks 1 to 6 passed: the plaintext (canonical JSON) and the
        /// sender's principal, `member:<device_id>`.
        Open { plain_json: String, sender: String },
        /// Signed at a head beyond this host's list: judged again after each
        /// device-list advance and each change of the keys it accepts.
        /// `device_id` is the claimed one.
        Pending { device_id: String },
        /// Refused before the copy was shown to be the sender's; `evidence`
        /// (hex) is what the host keeps it under. It claims no id.
        Refused { reason: String, evidence: String },
        /// Refused after the sender's key verified it, intact: it claims
        /// `(device_id, object_id)`. `closed` when step 6 refused a task for
        /// what it says without contradicting its body
        /// (`attachments_not_allowed`, `invalid_task`), else absent.
        RefusedAuthenticated {
            object_id: String,
            reason: String,
            device_id: String,
            closed: Option<NativeClosedData>,
        },
        /// A local failure (the key provider): nothing is decided; retry.
        Unavailable { code: String, detail: String },
    }
}

#[cfg(feature = "test-vectors")]
record! {
    /// A native envelope's body before the seal names its `sealed_hash`
    /// (known-answer vectors only).
    pub struct NativeFieldsData {
        pub account_id: String,
        /// Lowercase hex.
        pub genesis_hash: String,
        pub device_id: String,
        pub recipient: MailHostData,
        /// 16 lowercase hex.
        pub enc_kid: String,
        pub id: String,
        pub created_at: u64,
        pub expires_at: u64,
        pub signed_at_head: crate::types::LogHead,
    }
}

impl NativeMailData {
    fn to_send(&self) -> Result<NativeSend> {
        Ok(NativeSend {
            device_id: self.device_id.clone(),
            host_id: self.host_id.clone(),
            created_at: safe_int(self.created_at, "created_at")?,
            expires_at: safe_int(self.expires_at, "expires_at")?,
        })
    }
}

/// A JSON input read strictly (I-JSON, integers only, no duplicate key).
fn strict(json_text: &str) -> CoreResult<Value> {
    Ok(parse_strict(
        json_text.as_bytes(),
        MAX_MAIL_OBJECT_BYTES,
        Numbers::IntegersOnly,
    )?)
}

/// A plaintext as the receiver reads it: its canonical form through the
/// receiver's own strict parse (exactly its fields, no `null`).
fn plain_of(value: Value) -> CoreResult<NativePlain> {
    let text = jcs(&value).map_err(|_| Error::Malformed("plaintext outside canonical JSON"))?;
    NativePlain::parse(text.as_bytes())
}

/// The stop's plaintext.
fn stop_plain(stop: &NativeStopData) -> CoreResult<NativePlain> {
    plain_of(match stop {
        NativeStopData::Cancel { task_id } => json!({"kind": "cancel", "task_id": task_id}),
        NativeStopData::Interrupt {
            task_id,
            rollback_task_id: None,
        } => json!({"kind": "interrupt", "task_id": task_id}),
        NativeStopData::Interrupt {
            task_id,
            rollback_task_id: Some(rollback),
        } => json!({"kind": "interrupt", "task_id": task_id, "rollback": {"task_id": rollback}}),
        NativeStopData::Complete {
            task_id,
            result_json,
        } => json!({"kind": "complete", "task_id": task_id, "result": strict(result_json)?}),
    })
}

fn seal_for(
    provider: &dyn KeyProvider,
    auth_key_id: &str,
    list: &atem_client::membership::Membership,
    mail: &NativeMailData,
    plain: &NativePlain,
) -> Result<NativeMailObject> {
    let object = native::seal_native_for(
        provider,
        &KeyId::new(auth_key_id),
        list,
        &mail.to_send()?,
        plain,
    )?;
    Ok(NativeMailObject {
        id: native::NativeBody::from_object(&object)?.fields.id,
        object_json: object_json(&object),
    })
}

pub(crate) fn seal_task_with(
    provider: &dyn KeyProvider,
    auth_key_id: &str,
    log: &MembershipLog,
    mail: &NativeMailData,
    route_id: &str,
    route_revision: u64,
    task_json: &str,
) -> Result<NativeMailObject> {
    let task = strict(task_json)?;
    // A copy of the log: no binding lock is held while the provider signs.
    let list = log.lock().clone();
    let to = native::native_recipient(&list, &mail.host_id).map_err(Error::Malformed)?;
    let plain = plain_of(json!({
        "kind": "task",
        "host": {
            "account_id": list.account_id(),
            "atem_device_id": to.host.host_id,
            "host_trust_gen": to.host.host_trust_gen,
        },
        "route_id": route_id,
        "route_revision": safe_int(route_revision, "route_revision")?,
        "task": task,
    }))?;
    seal_for(provider, auth_key_id, &list, mail, &plain)
}

pub(crate) fn seal_stop_with(
    provider: &dyn KeyProvider,
    auth_key_id: &str,
    log: &MembershipLog,
    mail: &NativeMailData,
    stop: &NativeStopData,
) -> Result<NativeMailObject> {
    let plain = stop_plain(stop)?;
    let list = log.lock().clone();
    seal_for(provider, auth_key_id, &list, mail, &plain)
}

pub(crate) fn recipient_of(log: &MembershipLog, host_id: &str) -> NativeRecipientInfo {
    match native::native_recipient(&log.lock(), host_id) {
        Ok(to) => NativeRecipientInfo::Recipient {
            host: to.host.into(),
            enc_kid: to.enc_kid,
        },
        Err(reason) => NativeRecipientInfo::NoRecipient {
            reason: reason.into(),
        },
    }
}

pub(crate) fn standing_of(log: &MembershipLog, device_id: &str, signed_seq: u64) -> Option<String> {
    native::native_standing(&log.lock(), device_id, signed_seq)
        .err()
        .map(str::to_owned)
}

#[cfg(feature = "test-vectors")]
impl NativeFieldsData {
    fn to_fields(&self) -> Result<native::NativeFields> {
        let fields = native::NativeFields {
            account_id: self.account_id.clone(),
            genesis_hash: atem_client::encoding::Hash32::from_hex(&self.genesis_hash)?,
            device_id: self.device_id.clone(),
            recipient: atem_client::host_mail::HostRef {
                host_id: self.recipient.host_id.clone(),
                host_trust_gen: safe_int(self.recipient.host_trust_gen, "host_trust_gen")?,
            },
            enc_kid: self.enc_kid.clone(),
            id: self.id.clone(),
            created_at: safe_int(self.created_at, "created_at")?,
            expires_at: safe_int(self.expires_at, "expires_at")?,
            signed_at_head: atem_client::membership::Head {
                seq: safe_int(self.signed_at_head.seq, "signed_at_head.seq")?,
                hash: atem_client::encoding::Hash32::from_hex(&self.signed_at_head.hash)?,
            },
        };
        fields.check()?;
        Ok(fields)
    }
}

#[cfg(feature = "test-vectors")]
pub(crate) fn seal_with_ikm_with(
    provider: &dyn KeyProvider,
    auth_key_id: &str,
    fields: &NativeFieldsData,
    plain_json: &str,
    recipient_enc: &crate::types::PublicKeyData,
    ikm_e: &[u8],
) -> Result<String> {
    let plain = plain_of(strict(plain_json)?)?;
    let ikm: [u8; 32] = ikm_e
        .try_into()
        .map_err(|_| crate::error::AtemError::malformed("ikm_e is 32 bytes"))?;
    let object = native::seal_native_envelope_with_ikm(
        provider,
        &KeyId::new(auth_key_id),
        &fields.to_fields()?,
        &plain,
        &recipient_enc.to_key()?,
        &ikm,
    )?;
    Ok(object_json(&object))
}

/// A verdict's plaintext as canonical JSON; an error (none for a plaintext
/// the core just read) decides nothing.
#[cfg(feature = "host")]
fn plain_json(plain: &NativePlain) -> std::result::Result<String, (String, String)> {
    plain
        .to_bytes()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| (e.code().into(), e.to_string()))
}

#[cfg(feature = "host")]
impl From<native::NativeVerdict> for NativeVerdictInfo {
    fn from(v: native::NativeVerdict) -> Self {
        use native::NativeVerdict;
        let unavailable = |(code, detail)| NativeVerdictInfo::Unavailable { code, detail };
        match v {
            NativeVerdict::Open { plain, sender } => match plain_json(&plain) {
                Ok(plain_json) => NativeVerdictInfo::Open { plain_json, sender },
                Err(e) => unavailable(e),
            },
            NativeVerdict::Pending { device_id } => NativeVerdictInfo::Pending { device_id },
            NativeVerdict::Refused { reason, evidence } => NativeVerdictInfo::Refused {
                reason: reason.into(),
                evidence: evidence.to_hex(),
            },
            NativeVerdict::RefusedAuthenticated {
                object_id,
                reason,
                device_id,
                closed,
            } => NativeVerdictInfo::RefusedAuthenticated {
                object_id,
                reason: reason.into(),
                device_id,
                closed: closed.map(|c| NativeClosedData {
                    task_id: c.task_id,
                    workflow_id: c.workflow_id,
                    expires_at: c.expires_at,
                }),
            },
            NativeVerdict::Unavailable { error } => NativeVerdictInfo::Unavailable {
                code: error.code().into(),
                detail: error.to_string(),
            },
        }
    }
}

#[cfg(feature = "host")]
pub(crate) fn open_native_envelope_with(
    object_json: &str,
    log: &MembershipLog,
    me: &crate::host_mail::MailRecipientData,
    provider: &dyn KeyProvider,
    now_ms: u64,
) -> Result<NativeVerdictInfo> {
    let object = crate::host_mail::mail_object(object_json)?;
    let me = me.to_recipient()?;
    // A copy of the log: no binding lock is held while the provider opens.
    let list = log.lock().clone();
    Ok(native::open_native_envelope(&object, &list, &me, provider, now_ms).into())
}

/// A task (`work_enqueue`'s `task`, `task_json`: `{task_id, workflow_id,
/// target, expires_at, prompt, context}`, no attachments) to `mail.host_id`
/// on route `route_id` at `route_revision`, sealed and signed: the
/// `atem-native-envelope`'s id and wire JSON. The task's `target` must name the
/// host at the generation the list holds (`native_mail_recipient`) and its
/// `expires_at` must be `mail.expires_at`. The provider signs with
/// `auth_key_id` (this device's `auth_key`) under purpose `NativeMail`.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn native_mail_seal_task(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    auth_key_id: String,
    log: Arc<MembershipLog>,
    mail: NativeMailData,
    route_id: String,
    route_revision: u64,
    task_json: String,
) -> Result<NativeMailObject> {
    seal_task_with(
        &crate::provider::Platform(provider),
        &auth_key_id,
        &log,
        &mail,
        &route_id,
        route_revision,
        &task_json,
    )
}

/// A stop (`stop`: cancel, interrupt with an optional rollback, or
/// complete) of a task this phone sent, to `mail.host_id`, as
/// `native_mail_seal_task` seals a task.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn native_mail_seal_stop(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    auth_key_id: String,
    log: Arc<MembershipLog>,
    mail: NativeMailData,
    stop: NativeStopData,
) -> Result<NativeMailObject> {
    seal_stop_with(
        &crate::provider::Platform(provider),
        &auth_key_id,
        &log,
        &mail,
        &stop,
    )
}

/// Whether `host_id` can take offline tasks from this list, and where an
/// object to it is sealed.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn native_mail_recipient(log: Arc<MembershipLog>, host_id: String) -> NativeRecipientInfo {
    recipient_of(&log, &host_id)
}

/// Whether `device_id` may send native mail as this list stands: `None`
/// when it is an active native member holding `control` at the list's head
/// and at every head since `signed_seq` (the head an object was signed at;
/// the list's own head for one about to be signed), else the reason:
/// `signed_at_head_ahead`, `unknown_sender`, `not_a_native`,
/// `removed_sender`, `sender_not_active`, `signed_at_head_before_member`,
/// `no_control` or `control_lapsed`.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn native_mail_standing(
    log: Arc<MembershipLog>,
    device_id: String,
    signed_seq: u64,
) -> Option<String> {
    standing_of(&log, &device_id, signed_seq)
}

/// A native envelope of the given fields sealed with the HPKE ephemeral
/// `DeriveKeyPair(ikm_e)`, for the known-answer vectors only (feature
/// `test-vectors`).
#[cfg(all(feature = "uniffi", feature = "test-vectors"))]
#[uniffi::export]
pub fn seal_native_envelope_with_ikm(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    auth_key_id: String,
    fields: NativeFieldsData,
    plain_json: String,
    recipient_enc: crate::types::PublicKeyData,
    ikm_e: Vec<u8>,
) -> Result<String> {
    seal_with_ikm_with(
        &crate::provider::Platform(provider),
        &auth_key_id,
        &fields,
        &plain_json,
        &recipient_enc,
        &ikm_e,
    )
}

/// The receiver's checks 1 to 6 of a native envelope (host role), against
/// its device list `log`, as `me` (opening with a key of `me.keys` in
/// `provider`) at `now_ms`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
pub fn open_native_envelope(
    object_json: String,
    log: Arc<MembershipLog>,
    me: crate::host_mail::MailRecipientData,
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    now_ms: u64,
) -> Result<NativeVerdictInfo> {
    open_native_envelope_with(
        &object_json,
        &log,
        &me,
        &crate::provider::Platform(provider),
        now_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stop's plaintext is the receiver's reading of exactly what the
    /// variant names, a rollback only when it names one.
    #[test]
    fn a_stop_is_the_plaintext_the_receiver_reads() {
        const TASK: &str = "34796763-3c02-4118-ab6a-370cbb88ebae";
        const ROLLBACK: &str = "966810ae-b0de-4f04-bfbb-3ea35ac9ece0";
        let bytes = |stop: NativeStopData| {
            String::from_utf8(stop_plain(&stop).unwrap().to_bytes().unwrap().to_vec()).unwrap()
        };
        assert_eq!(
            bytes(NativeStopData::Cancel {
                task_id: TASK.into()
            }),
            format!(r#"{{"kind":"cancel","task_id":"{TASK}"}}"#)
        );
        assert_eq!(
            bytes(NativeStopData::Interrupt {
                task_id: TASK.into(),
                rollback_task_id: None
            }),
            format!(r#"{{"kind":"interrupt","task_id":"{TASK}"}}"#)
        );
        assert_eq!(
            bytes(NativeStopData::Interrupt {
                task_id: TASK.into(),
                rollback_task_id: Some(ROLLBACK.into())
            }),
            format!(
                r#"{{"kind":"interrupt","rollback":{{"task_id":"{ROLLBACK}"}},"task_id":"{TASK}"}}"#
            )
        );
        let digest = atem_client::session::host_work::digest(b"Done");
        let result = format!(
            r#"{{"text":"Done","version":1,"kind":"memory","id":"ctx-1","digest":"{digest}"}}"#
        );
        let result = result.as_str();
        assert!(
            bytes(NativeStopData::Complete {
                task_id: TASK.into(),
                result_json: result.into()
            })
            .starts_with(r#"{"kind":"complete","result":{"digest":"#)
        );
        // Refused as the receiver refuses them: a rollback naming the task,
        // a v5 id, a result with an unknown field or a `null`, a result
        // that isn't strict JSON.
        for stop in [
            NativeStopData::Interrupt {
                task_id: TASK.into(),
                rollback_task_id: Some(TASK.into()),
            },
            NativeStopData::Cancel {
                task_id: "34796763-3c02-5118-ab6a-370cbb88ebae".into(),
            },
            NativeStopData::Complete {
                task_id: TASK.into(),
                result_json: result.replace(r#""text""#, r#""more":1,"text""#),
            },
            NativeStopData::Complete {
                task_id: TASK.into(),
                result_json: result.replace(r#""Done""#, "null"),
            },
            NativeStopData::Complete {
                task_id: TASK.into(),
                result_json: r#"{"a":1,"a":2}"#.into(),
            },
        ] {
            assert!(stop_plain(&stop).is_err(), "{stop:?}");
        }
    }

    /// The times reach the core only as safe integers.
    #[test]
    fn the_times_are_safe_integers() {
        let mail = |created_at| NativeMailData {
            device_id: "dev-phone".into(),
            host_id: "host-b".into(),
            created_at,
            expires_at: 2,
        };
        assert!(mail(1).to_send().is_ok());
        assert_eq!(mail(1 << 53).to_send().unwrap_err().code(), "not_canonical");
    }
}
