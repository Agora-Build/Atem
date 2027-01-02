//! The WASM surface (wasm-bindgen; feature `wasm`): the same objects and
//! functions as the UniFFI surface, for browsers and Node bots.
//!
//! - Times are JS numbers (milliseconds; all r9 times are below 2^53).
//! - Bytes are `Uint8Array`; records come back as plain objects (camelCase
//!   fields; enums with data as `{type, …}`, unit enums as strings).
//! - Errors are thrown as `Error` objects with `kind` (the `AtemError`
//!   variant), `code` (stable) and the variant's other fields.
//! - A browser signs with its non-extractable WebCrypto P-256 key through
//!   the deferred handshake: `onAcceptDeferred` returns the request,
//!   `crypto.subtle.sign({name:"ECDSA", hash:"SHA-256"}, key, input)` makes
//!   the 64-byte `r‖s`, `finishWithSignature` takes it.
//! - Bots (feature `software-keys`) hold their service key in a
//!   `SoftwareKeyStore` loaded from their own secret store.
//!
//! What browsers never do (R9.6: only native members sign entries and
//! receive push hints) is left out unless `software-keys` gives a bot or a
//! test a key store to do it with.
use std::sync::Arc;

use serde::Deserialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::error::AtemError;
use crate::types::{
    ApprovalChoice, ClientIdentity, ControlFeedPos, ControlRecordBody, Deliver, DeviceKind,
    HostClock, KeyAlg, PrincipalKind, PublicKeyData, PushRecipient, PushStage, PushVerifier,
    SignLabelKind,
};

type JsResult<T> = Result<T, JsValue>;

fn js_error(e: AtemError) -> JsValue {
    let error = js_sys::Error::new(&e.to_string());
    let set = |k: &str, v: JsValue| {
        let _ = js_sys::Reflect::set(&error, &JsValue::from_str(k), &v);
    };
    let kind = match &e {
        AtemError::Invalid { .. } => "invalid",
        AtemError::Membership { .. } => "membership",
        AtemError::Channel { .. } => "channel",
        AtemError::Refused { .. } => "refused",
        AtemError::BadWelcome { .. } => "bad_welcome",
        AtemError::Request { .. } => "request",
        AtemError::Restore { .. } => "restore",
        AtemError::Publish { .. } => "publish",
        AtemError::Push { .. } => "push",
        AtemError::Stored { .. } => "stored",
        AtemError::State { .. } => "state",
        AtemError::Report { .. } => "report",
        AtemError::Credential { .. } => "credential",
        AtemError::Custody { .. } => "custody",
        AtemError::Keys { .. } => "keys",
        AtemError::Field { .. } => "field",
        AtemError::Repos { .. } => "repos",
    };
    set("kind", kind.into());
    set("code", e.code().into());
    match &e {
        AtemError::Membership {
            detail,
            index: Some(i),
            ..
        } => {
            set("detail", detail.as_str().into());
            set("index", (*i as f64).into());
        }
        AtemError::Refused {
            detail,
            error_json,
            next,
            ..
        } => {
            if let Some(d) = detail {
                set("detail", d.as_str().into());
            }
            set("errorJson", error_json.as_str().into());
            set("next", to_js(next).unwrap_or(JsValue::NULL));
        }
        AtemError::BadWelcome { check } => set("detail", check.as_str().into()),
        AtemError::Custody { detail, denied, .. } => {
            set("detail", detail.as_str().into());
            if let Some(denied) = denied {
                set("denied", to_js(denied).unwrap_or(JsValue::NULL));
            }
        }
        AtemError::Invalid { detail, .. }
        | AtemError::Membership { detail, .. }
        | AtemError::Channel { detail, .. }
        | AtemError::Request { detail }
        | AtemError::Restore { detail, .. }
        | AtemError::Publish { detail, .. }
        | AtemError::Push { detail, .. }
        | AtemError::Stored { detail, .. }
        | AtemError::Report { detail, .. }
        | AtemError::Credential { detail, .. }
        | AtemError::Keys { detail, .. }
        | AtemError::Field { detail, .. }
        | AtemError::Repos { detail, .. }
        | AtemError::State { detail } => set("detail", detail.as_str().into()),
    }
    error.into()
}

fn to_js<T: serde::Serialize>(value: &T) -> JsResult<JsValue> {
    value
        .serialize(
            &serde_wasm_bindgen::Serializer::json_compatible().serialize_bytes_as_arrays(false),
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

fn ok<T: serde::Serialize>(r: Result<T, AtemError>) -> JsResult<JsValue> {
    to_js(&r.map_err(js_error)?)
}

fn err<T>(r: Result<T, AtemError>) -> JsResult<T> {
    r.map_err(js_error)
}

fn bad(what: &str) -> JsValue {
    js_error(AtemError::malformed(what))
}

fn ms(v: f64) -> JsResult<u64> {
    if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= 9_007_199_254_740_991.0 {
        Ok(v as u64)
    } else {
        Err(bad("a time is a non-negative safe integer (ms)"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsClock {
    wall_ms: f64,
    mono_ms: f64,
    boot_id: String,
}

fn clock(v: JsValue) -> JsResult<HostClock> {
    let c: JsClock =
        serde_wasm_bindgen::from_value(v).map_err(|_| bad("clock {wallMs, monoMs, bootId}"))?;
    Ok(HostClock {
        wall_ms: ms(c.wall_ms)?,
        mono_ms: ms(c.mono_ms)?,
        boot_id: c.boot_id,
    })
}

fn alg(name: &str) -> JsResult<KeyAlg> {
    match name {
        "p256" => Ok(KeyAlg::P256),
        "ed25519" => Ok(KeyAlg::Ed25519),
        "x25519" => Ok(KeyAlg::X25519),
        _ => Err(bad("alg is p256, ed25519 or x25519")),
    }
}

fn key(alg_name: &str, raw: Vec<u8>) -> JsResult<PublicKeyData> {
    Ok(PublicKeyData {
        alg: alg(alg_name)?,
        raw,
    })
}

fn label(name: &str) -> JsResult<SignLabelKind> {
    Ok(match name {
        "membership_entry" => SignLabelKind::MembershipEntry,
        "recovery_cosign" => SignLabelKind::RecoveryCosign,
        "browser_grant" => SignLabelKind::BrowserGrant,
        "push_hint" => SignLabelKind::PushHint,
        "seen" => SignLabelKind::Seen,
        "channel_host" => SignLabelKind::ChannelHost,
        "channel_client" => SignLabelKind::ChannelClient,
        "host_work_control" => SignLabelKind::HostWorkControl,
        "verifier_report" => SignLabelKind::VerifierReport,
        "signer_report" => SignLabelKind::SignerReport,
        "station_binding" => SignLabelKind::StationBinding,
        "cred_row" => SignLabelKind::CredRow,
        "cred_manifest" => SignLabelKind::CredManifest,
        "scope_directory" => SignLabelKind::ScopeDirectory,
        "cred_grant" => SignLabelKind::CredGrant,
        "host_lock" => SignLabelKind::HostLock,
        "custody" => SignLabelKind::Custody,
        "unlock_grant_v2" => SignLabelKind::UnlockGrantV2,
        "account_state_v2" => SignLabelKind::AccountStateV2,
        "grant_v2" => SignLabelKind::GrantV2,
        "command" => SignLabelKind::Command,
        _ => return Err(bad("unknown label")),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsRecipient {
    device_class: String,
    connected: bool,
    immediate_mobile: bool,
}

fn recipient(v: JsValue) -> JsResult<PushRecipient> {
    let r: JsRecipient = serde_wasm_bindgen::from_value(v)
        .map_err(|_| bad("recipient {deviceClass, connected, immediateMobile}"))?;
    Ok(PushRecipient {
        device_class: match r.device_class.as_str() {
            "desktop" => DeviceKind::Desktop,
            "mobile" => DeviceKind::Mobile,
            _ => return Err(bad("deviceClass is desktop or mobile")),
        },
        connected: r.connected,
        immediate_mobile: r.immediate_mobile,
    })
}

fn stage(name: &str) -> JsResult<PushStage> {
    Ok(match name {
        "in_app" => PushStage::InApp,
        "desktop_os" => PushStage::DesktopOs,
        "mobile_immediate" => PushStage::MobileImmediate,
        "mobile" => PushStage::Mobile,
        _ => return Err(bad("unknown stage")),
    })
}

fn approval_ref(v: JsValue) -> JsResult<crate::types::ApprovalRef> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct R {
        account_id: String,
        genesis_hash: String,
        host_id: String,
        host_trust_gen: f64,
        session_id: String,
        process_gen: String,
        approval_id: String,
    }
    let r: R = serde_wasm_bindgen::from_value(v).map_err(|_| bad("approval ref"))?;
    Ok(crate::types::ApprovalRef {
        account_id: r.account_id,
        genesis_hash: r.genesis_hash,
        host_id: r.host_id,
        host_trust_gen: ms(r.host_trust_gen)?,
        session_id: r.session_id,
        process_gen: r.process_gen,
        approval_id: r.approval_id,
    })
}

fn head(v: JsValue) -> JsResult<crate::types::LogHead> {
    #[derive(Deserialize)]
    struct H {
        seq: f64,
        hash: String,
    }
    let h: H = serde_wasm_bindgen::from_value(v).map_err(|_| bad("head {seq, hash}"))?;
    Ok(crate::types::LogHead {
        seq: ms(h.seq)?,
        hash: h.hash,
    })
}

// ------------------------------------------------------------ encoding

#[wasm_bindgen(js_name = encodeFields)]
pub fn encode_fields(fields: Vec<js_sys::Uint8Array>) -> Vec<u8> {
    crate::encoding::encode_fields(fields.iter().map(|f| f.to_vec()).collect())
}

#[wasm_bindgen(js_name = hashFields)]
pub fn hash_fields(fields: Vec<js_sys::Uint8Array>) -> String {
    crate::encoding::hash_fields(fields.iter().map(|f| f.to_vec()).collect())
}

#[wasm_bindgen(js_name = canonicalJson)]
pub fn canonical_json(json: String) -> JsResult<String> {
    err(crate::encoding::canonical_json(json))
}

/// `verifyCommit.host_trust_gen` (§R9.2), as a JS number (always a safe
/// integer).
#[wasm_bindgen(js_name = verifyCommitHostTrustGen)]
pub fn verify_commit_host_trust_gen(message_json: String) -> JsResult<f64> {
    err(crate::encoding::verify_commit_host_trust_gen(message_json)).map(|n| n as f64)
}

#[wasm_bindgen(js_name = signingInput)]
pub fn signing_input(label_name: &str, payload: Vec<u8>) -> JsResult<Vec<u8>> {
    Ok(crate::encoding::signing_input(label(label_name)?, payload))
}

#[wasm_bindgen(js_name = verifySignature)]
pub fn verify_signature(
    alg_name: &str,
    raw: Vec<u8>,
    label_name: &str,
    payload: Vec<u8>,
    signature: Vec<u8>,
) -> JsResult<()> {
    err(crate::encoding::verify_signature(
        key(alg_name, raw)?,
        label(label_name)?,
        payload,
        signature,
    ))
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = verifyRawSignature)]
pub fn verify_raw_signature(
    alg_name: &str,
    raw: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> JsResult<()> {
    err(crate::encoding::verify_raw_signature(
        key(alg_name, raw)?,
        message,
        signature,
    ))
}

#[wasm_bindgen(js_name = checkPublicKey)]
pub fn check_public_key(alg_name: &str, raw: Vec<u8>) -> JsResult<()> {
    err(crate::encoding::check_public_key(key(alg_name, raw)?))
}

#[wasm_bindgen(js_name = signedObjectInfo)]
pub fn signed_object_info(json: String) -> JsResult<JsValue> {
    ok(crate::encoding::signed_object_info(json))
}

#[wasm_bindgen(js_name = verifySignedObject)]
pub fn verify_signed_object(json: String, alg_name: &str, raw: Vec<u8>) -> JsResult<()> {
    err(crate::encoding::verify_signed_object(
        json,
        key(alg_name, raw)?,
    ))
}

#[wasm_bindgen(js_name = encKid)]
pub fn enc_kid(x25519_raw: Vec<u8>) -> JsResult<String> {
    err(crate::encoding::enc_kid(key("x25519", x25519_raw)?))
}

#[wasm_bindgen(js_name = ed25519PublicToX25519)]
pub fn ed25519_public_to_x25519(raw: Vec<u8>) -> JsResult<Vec<u8>> {
    err(crate::encoding::ed25519_public_to_x25519(key(
        "ed25519", raw,
    )?))
}

// ------------------------------------------------------- the verifier

/// This binding's device-list verifier: `{version, actions}` (session-v1
/// R9.2 "How a verifier reports itself"; Atem's proposal, for Astation's
/// agreement).
#[wasm_bindgen(js_name = verifierInventory)]
pub fn verifier_inventory() -> JsResult<JsValue> {
    to_js(&crate::log::verifier_inventory())
}

/// The device check's requirement of one unsigned membership-entry body
/// (`log::membership_required_version`): `null`, or `{action,
/// minimumVersion}`. A body that doesn't parse throws `kind: "membership"`,
/// `code: "membership_invalid"`, `detail` the verifier's code.
#[wasm_bindgen(js_name = membershipRequiredVersion)]
pub fn membership_required_version(body_json: String) -> JsResult<JsValue> {
    to_js(&err(crate::log::membership_required_version(body_json))?)
}

// ------------------------------------------------- verifier reports

/// A minter's fresh challenge for a member's verifier report
/// (`member_report::verifier_report_challenge`): canonical JSON, a 32-byte
/// nonce from `crypto.getRandomValues`. Throws `kind: "report"`, `code:
/// "malformed"` for a field outside its grammar.
#[wasm_bindgen(js_name = verifierReportChallenge)]
pub fn verifier_report_challenge(
    signer: String,
    slot: String,
    origin: String,
    connection: f64,
    issued_at: f64,
    expires_at: f64,
) -> JsResult<String> {
    err(crate::member_report::verifier_report_challenge(
        signer,
        slot,
        origin,
        ms(connection)?,
        ms(issued_at)?,
        ms(expires_at)?,
    ))
}

/// A challenge's fields: `{signer, slot, origin, connection, nonce,
/// issuedAt, expiresAt}` (`kind: "report"`, `code: "malformed"` otherwise).
#[wasm_bindgen(js_name = parseVerifierReportChallenge)]
pub fn parse_verifier_report_challenge(challenge_json: String) -> JsResult<JsValue> {
    ok(crate::member_report::parse_verifier_report_challenge(
        challenge_json,
    ))
}

/// This WASM instance's process generation (base64url, 16 bytes), drawn
/// once per instance: the `process` of every report it builds.
#[wasm_bindgen(js_name = verifierReportProcess)]
pub fn verifier_report_process() -> String {
    crate::member_report::verifier_report_process()
}

/// Verifies a report against `log` at its head and the stored challenge
/// (`member_report::verify_verifier_report`): `{signer, kind, slot,
/// process, connection, head, atHead, inventory, expiresAt}`, or throws
/// `kind: "report"` with the first failure's `code`.
#[wasm_bindgen(js_name = verifyVerifierReport)]
pub fn verify_verifier_report(
    log: &MembershipLog,
    report_json: String,
    expected_challenge_json: String,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(crate::member_report::verify_verifier_report(
        log.0.clone(),
        report_json,
        expected_challenge_json,
        ms(now_ms)?,
    ))
}

/// A report waiting for its signature (`member_report::VerifierReportRequest`):
/// an immutable handle on the body the core built. A browser or a bot whose
/// key answers later signs `signRequest().input` and hands the signature to
/// `finish`, which takes only a signature over the held body by its signer.
#[wasm_bindgen]
pub struct VerifierReportRequest(crate::member_report::VerifierReportRequest);

#[wasm_bindgen]
impl VerifierReportRequest {
    #[wasm_bindgen(constructor)]
    pub fn new(
        log: &MembershipLog,
        challenge_json: String,
        signer: String,
        slot: String,
        origin: String,
        key_id: String,
        now_ms: f64,
    ) -> JsResult<VerifierReportRequest> {
        Ok(VerifierReportRequest(err(
            crate::member_report::VerifierReportRequest::build(
                &log.0,
                &challenge_json,
                &signer,
                &slot,
                &origin,
                key_id,
                ms(now_ms)?,
            ),
        )?))
    }

    /// `{keyId, purpose: "verifier_report", freshConfirmation: false, label,
    /// input, bodyJson}`.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }

    /// The held body (canonical JSON).
    #[wasm_bindgen(js_name = bodyJson)]
    pub fn body_json(&self) -> String {
        self.0.body_json()
    }

    /// The report with `signature` (throws `kind: "report"`, `code:
    /// "bad_signature"` for one that isn't the signer's over the held body).
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<String> {
        err(self.0.finish(signature))
    }
}

/// A report signed at once with a key of a software store (a bot's own
/// service key): `member_report::sign_verifier_report`.
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signVerifierReport)]
#[allow(clippy::too_many_arguments)]
pub fn sign_verifier_report(
    store: &SoftwareKeyStore,
    log: &MembershipLog,
    challenge_json: String,
    signer: String,
    slot: String,
    origin: String,
    key_id: String,
    now_ms: f64,
) -> JsResult<String> {
    err(crate::member_report::sign_verifier_report_with(
        &*store.0,
        &log.0,
        &challenge_json,
        &signer,
        &slot,
        &origin,
        key_id,
        ms(now_ms)?,
    ))
}

// ---------------------------------------------------- signer reports

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsRecovery {
    generation: String,
    plan_id: String,
    candidate_feed_id: String,
    source_hash: String,
    evidence_hash: String,
}

fn signer_recovery(v: JsValue) -> JsResult<crate::types::SignerReportRecovery> {
    only_fields(
        &v,
        &[
            "generation",
            "planId",
            "candidateFeedId",
            "sourceHash",
            "evidenceHash",
        ],
        "recovery",
    )?;
    let r: JsRecovery = serde_wasm_bindgen::from_value(v).map_err(|_| {
        bad("recovery {generation, planId, candidateFeedId, sourceHash, evidenceHash}")
    })?;
    Ok(crate::types::SignerReportRecovery {
        generation: r.generation,
        plan_id: r.plan_id,
        candidate_feed_id: r.candidate_feed_id,
        source_hash: r.source_hash,
        evidence_hash: r.evidence_hash,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsJournal {
    id: String,
    since: f64,
    revision: f64,
    records: Vec<String>,
    drafts: Vec<String>,
    processes: Vec<String>,
}

fn signer_journal(v: JsValue) -> JsResult<crate::types::SignerJournalView> {
    only_fields(
        &v,
        &["id", "since", "revision", "records", "drafts", "processes"],
        "journal",
    )?;
    let j: JsJournal = serde_wasm_bindgen::from_value(v)
        .map_err(|_| bad("journal {id, since, revision, records, drafts, processes}"))?;
    let count = |v: f64, what: &str| {
        ms(v).map_err(|_| bad(&format!("journal.{what} is a non-negative safe integer")))
    };
    Ok(crate::types::SignerJournalView {
        id: j.id,
        since: count(j.since, "since")?,
        revision: count(j.revision, "revision")?,
        records: j.records,
        drafts: j.drafts,
        processes: j.processes,
    })
}

/// A Station's fresh challenge for a manager's signer report
/// (`member_report::signer::signer_report_challenge`): canonical JSON, a
/// 32-byte nonce from `crypto.getRandomValues`; `recovery` is
/// `{generation, planId, candidateFeedId, sourceHash, evidenceHash}`
/// (`generation` a decimal string). Throws `kind: "report"`, `code:
/// "malformed"` for a field outside its grammar.
#[wasm_bindgen(js_name = signerReportChallenge)]
pub fn signer_report_challenge(
    signer: String,
    slot: String,
    origin: String,
    connection: f64,
    issued_at: f64,
    expires_at: f64,
    recovery: JsValue,
) -> JsResult<String> {
    err(crate::member_report::signer::signer_report_challenge(
        signer,
        slot,
        origin,
        ms(connection)?,
        ms(issued_at)?,
        ms(expires_at)?,
        signer_recovery(recovery)?,
    ))
}

/// A challenge's fields: `{signer, slot, origin, connection, nonce,
/// issuedAt, expiresAt, recovery: {generation, planId, candidateFeedId,
/// sourceHash, evidenceHash}}` (`kind: "report"`, `code: "malformed"`
/// otherwise).
#[wasm_bindgen(js_name = parseSignerReportChallenge)]
pub fn parse_signer_report_challenge(challenge_json: String) -> JsResult<JsValue> {
    ok(crate::member_report::signer::parse_signer_report_challenge(
        challenge_json,
    ))
}

/// Verifies a signer report against `log` at its head, the stored
/// challenge, the exported signed records and the exported roster (each
/// process generation base64url)
/// (`member_report::signer::verify_signer_report`): `{signer, slot,
/// process, connection, head, atHead, recovery, journal: {id, since,
/// revision, records, recordsHash, drafts, draftsHash, processes,
/// processesHash}, records, processes}`, or throws `kind: "report"` with
/// the first failure's `code` (`processes_mismatch` after
/// `records_mismatch`).
#[wasm_bindgen(js_name = verifySignerReport)]
pub fn verify_signer_report(
    log: &MembershipLog,
    report_json: String,
    expected_challenge_json: String,
    exported_records_json: Vec<String>,
    exported_processes: Vec<String>,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(crate::member_report::signer::verify_signer_report(
        log.0.clone(),
        report_json,
        expected_challenge_json,
        exported_records_json,
        exported_processes,
        ms(now_ms)?,
    ))
}

/// The plan predicate (`member_report::signer::signer_report_plan_record`):
/// whether a control record's body is one of the plan's records for
/// `member` (`member:<id>`) at `origin` (exact), by the rule
/// `SignerReportRequest` reads a journal's bodies with: `{type: "in_plan"}`
/// or `{type: "not_in_plan", reason}` (`another_account`,
/// `another_genesis`, `another_signer`, `another_origin`; the reasons and
/// their order Atem's reading, agreed with Astation, Astation #114 comment
/// 7209301522), or throws `kind: "report"`, `code: "malformed"` (this
/// member's cover, hold or release; a body that isn't a control record's;
/// a member or origin outside its grammar).
#[wasm_bindgen(js_name = signerReportPlanRecord)]
pub fn signer_report_plan_record(
    log: &MembershipLog,
    body_json: String,
    member: String,
    origin: String,
) -> JsResult<JsValue> {
    ok(crate::member_report::signer::signer_report_plan_record(
        log.0.clone(),
        body_json,
        member,
        origin,
    ))
}

/// A signer report waiting for its signature
/// (`member_report::signer::SignerReportRequest`): an immutable handle on
/// the body the core built from the journal (`{id, since, revision,
/// records, drafts, processes}`, the bodies as JSON texts, `processes` the
/// journal's roster, this instance's own process among them). A key that
/// answers later
/// signs `signRequest().input` after the owner's fresh confirmation and
/// hands the signature to `finish`, which takes only a signature over the
/// held body by its signer.
#[wasm_bindgen]
pub struct SignerReportRequest(crate::member_report::signer::SignerReportRequest);

#[wasm_bindgen]
impl SignerReportRequest {
    #[wasm_bindgen(constructor)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        log: &MembershipLog,
        challenge_json: String,
        signer: String,
        slot: String,
        origin: String,
        journal: JsValue,
        key_id: String,
        now_ms: f64,
    ) -> JsResult<SignerReportRequest> {
        Ok(SignerReportRequest(err(
            crate::member_report::signer::SignerReportRequest::build(
                &log.0,
                &challenge_json,
                &signer,
                &slot,
                &origin,
                &signer_journal(journal)?,
                key_id,
                ms(now_ms)?,
            ),
        )?))
    }

    /// `{keyId, purpose: "signer_report", freshConfirmation: true, label,
    /// input, bodyJson}`.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }

    /// The held body (canonical JSON).
    #[wasm_bindgen(js_name = bodyJson)]
    pub fn body_json(&self) -> String {
        self.0.body_json()
    }

    /// The report with `signature` (throws `kind: "report"`, `code:
    /// "bad_signature"` for one that isn't the signer's over the held body).
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<String> {
        err(self.0.finish(signature))
    }
}

/// A signer report signed at once with a key of a software store
/// (`member_report::signer::sign_signer_report`; tests and tools: a
/// native's key is never a software key).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signSignerReport)]
#[allow(clippy::too_many_arguments)]
pub fn sign_signer_report(
    store: &SoftwareKeyStore,
    log: &MembershipLog,
    challenge_json: String,
    signer: String,
    slot: String,
    origin: String,
    journal: JsValue,
    key_id: String,
    now_ms: f64,
) -> JsResult<String> {
    err(crate::member_report::signer::sign_signer_report_with(
        &*store.0,
        &log.0,
        &challenge_json,
        &signer,
        &slot,
        &origin,
        &signer_journal(journal)?,
        key_id,
        ms(now_ms)?,
    ))
}

// --------------------------------------------------- station bindings

fn binding_action(name: &str) -> JsResult<crate::types::BindingAction> {
    use crate::types::BindingAction;
    Ok(match name {
        "bind" => BindingAction::Bind,
        "transfer" => BindingAction::Transfer,
        "unbind" => BindingAction::Unbind,
        _ => return Err(bad("action is bind, transfer or unbind")),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsClaims {
    issuer: String,
    subject: String,
    auth_time: f64,
}

fn auth_claims(v: JsValue) -> JsResult<crate::types::AuthClaims> {
    only_fields(&v, &["issuer", "subject", "authTime"], "claims")?;
    let c: JsClaims =
        serde_wasm_bindgen::from_value(v).map_err(|_| bad("claims {issuer, subject, authTime}"))?;
    Ok(crate::types::AuthClaims {
        issuer: c.issuer,
        subject: c.subject,
        auth_time: ms(c.auth_time).map_err(|_| bad("authTime is a non-negative safe integer"))?,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsExpected {
    #[serde(rename = "type")]
    kind: String,
    binding_id: Option<String>,
    version: Option<f64>,
    owner: Option<String>,
}

fn expected_binding(v: JsValue) -> JsResult<crate::types::ExpectedBinding> {
    use crate::types::ExpectedBinding;
    only_fields(
        &v,
        &["type", "bindingId", "version", "owner"],
        "expectedBinding",
    )?;
    let e: JsExpected = serde_wasm_bindgen::from_value(v)
        .map_err(|_| bad("expectedBinding {type, bindingId?, version?, owner?}"))?;
    if e.kind == "never_bound" {
        if e.binding_id.is_some() || e.version.is_some() || e.owner.is_some() {
            return Err(bad("a never_bound expectedBinding has its type alone"));
        }
        return Ok(ExpectedBinding::NeverBound);
    }
    let (Some(binding_id), Some(version), Some(owner)) = (e.binding_id, e.version, e.owner) else {
        return Err(bad(
            "a recorded expectedBinding has bindingId, version and owner",
        ));
    };
    let version = ms(version).map_err(|_| bad("version is a positive safe integer"))?;
    Ok(match e.kind.as_str() {
        "bound" => ExpectedBinding::Bound {
            binding_id,
            version,
            owner,
        },
        "unbound" => ExpectedBinding::Unbound {
            binding_id,
            version,
            owner,
        },
        "released" => ExpectedBinding::Released {
            binding_id,
            version,
            owner,
        },
        _ => return Err(bad("type is never_bound, bound, unbound or released")),
    })
}

/// A Station's fresh challenge for a manager's binding proof
/// (`station_binding::station_binding_challenge`): canonical JSON, a
/// 32-byte nonce from `crypto.getRandomValues`; `claims` is `{issuer,
/// subject, authTime}` (seconds), `head` `{seq, hash}`, `expectedBinding`
/// `{type: "never_bound"}` or `{type: "bound" | "unbound" | "released",
/// bindingId, version, owner}`. Throws `kind: "report"`, `code:
/// "malformed"` for a field outside its grammar or the per-action rules.
#[wasm_bindgen(js_name = stationBindingChallenge)]
#[allow(clippy::too_many_arguments)]
pub fn station_binding_challenge(
    action: String,
    origin: String,
    claims: JsValue,
    account_id: String,
    genesis_hash: String,
    head_value: JsValue,
    signer: String,
    expected: JsValue,
    issued_at: f64,
    expires_at: f64,
) -> JsResult<String> {
    err(crate::station_binding::station_binding_challenge(
        binding_action(&action)?,
        origin,
        auth_claims(claims)?,
        account_id,
        genesis_hash,
        head(head_value)?,
        signer,
        expected_binding(expected)?,
        ms(issued_at)?,
        ms(expires_at)?,
    ))
}

/// A challenge's fields: `{action, origin, issuer, subject, authTime,
/// accountId, genesisHash, head, signer, expectedBinding, nonce, issuedAt,
/// expiresAt}` (`kind: "report"`, `code: "malformed"` otherwise).
#[wasm_bindgen(js_name = parseStationBindingChallenge)]
pub fn parse_station_binding_challenge(challenge_json: String) -> JsResult<JsValue> {
    ok(crate::station_binding::parse_station_binding_challenge(
        challenge_json,
    ))
}

/// Verifies a binding proof against `log` at its head and the stored
/// challenge (`station_binding::verify_station_binding`): `{action,
/// signer, head, atHead, accountId, genesisHash, issuer, subject,
/// authTime, expectedBinding, nonce, expiresAt}` (require `atHead`), or
/// throws `kind: "report"` with the first failure's `code`.
#[wasm_bindgen(js_name = verifyStationBinding)]
pub fn verify_station_binding(
    log: &MembershipLog,
    proof_json: String,
    expected_challenge_json: String,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(crate::station_binding::verify_station_binding(
        log.0.clone(),
        proof_json,
        expected_challenge_json,
        ms(now_ms)?,
    ))
}

/// A binding proof waiting for its signature
/// (`station_binding::StationBindingRequest`): an immutable handle on the
/// challenge the core checked, held as the body. A key that answers later
/// signs `signRequest().input` after the owner's fresh confirmation and
/// hands the signature to `finish`, which takes only a signature over the
/// held body by its signer.
#[wasm_bindgen]
pub struct StationBindingRequest(crate::station_binding::StationBindingRequest);

#[wasm_bindgen]
impl StationBindingRequest {
    #[wasm_bindgen(constructor)]
    pub fn new(
        log: &MembershipLog,
        challenge_json: String,
        signer: String,
        origin: String,
        expected: JsValue,
        key_id: String,
        now_ms: f64,
    ) -> JsResult<StationBindingRequest> {
        Ok(StationBindingRequest(err(
            crate::station_binding::StationBindingRequest::build(
                &log.0,
                &challenge_json,
                &signer,
                &origin,
                &auth_claims(expected)?,
                key_id,
                ms(now_ms)?,
            ),
        )?))
    }

    /// `{keyId, purpose: "station_binding", freshConfirmation: true, label,
    /// input, bodyJson}`.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }

    /// The held body (canonical JSON): the challenge.
    #[wasm_bindgen(js_name = bodyJson)]
    pub fn body_json(&self) -> String {
        self.0.body_json()
    }

    /// The challenge's fields, for the confirmation.
    pub fn challenge(&self) -> JsResult<JsValue> {
        to_js(&self.0.challenge())
    }

    /// The proof with `signature` (throws `kind: "report"`, `code:
    /// "bad_signature"` for one that isn't the signer's over the held body).
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<String> {
        err(self.0.finish(signature))
    }
}

/// A binding proof signed at once with a key of a software store
/// (`station_binding::sign_station_binding`; tests and tools: a native's
/// key is never a software key).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signStationBinding)]
#[allow(clippy::too_many_arguments)]
pub fn sign_station_binding(
    store: &SoftwareKeyStore,
    log: &MembershipLog,
    challenge_json: String,
    signer: String,
    origin: String,
    expected: JsValue,
    key_id: String,
    now_ms: f64,
) -> JsResult<String> {
    err(crate::station_binding::sign_station_binding_with(
        &*store.0,
        &log.0,
        &challenge_json,
        &signer,
        &origin,
        &auth_claims(expected)?,
        key_id,
        ms(now_ms)?,
    ))
}

// ------------------------------------------------- account Credentials

/// Credentials' records with every counter, version and `dirCounter` a
/// `bigint` (a counter goes to 2^62, beyond a JS number's safe integers).
fn to_js_big<T: serde::Serialize>(value: &T) -> JsResult<JsValue> {
    value
        .serialize(
            &serde_wasm_bindgen::Serializer::json_compatible()
                .serialize_bytes_as_arrays(false)
                .serialize_large_number_types_as_bigints(true),
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

fn ok_big<T: serde::Serialize>(r: Result<T, AtemError>) -> JsResult<JsValue> {
    to_js_big(&r.map_err(js_error)?)
}

/// The record in the argument `what` of a Credentials export. The refusal
/// says what it takes ([`shape_of`]), never what was given: that may hold a
/// secret, and serde's own text repeats it.
fn from_js<T: serde::de::DeserializeOwned>(v: JsValue, what: &str) -> JsResult<T> {
    serde_wasm_bindgen::from_value(v).map_err(|_| {
        js_error(AtemError::Credential {
            code: "malformed".into(),
            detail: format!("{what}: expected {}", shape_of(what)),
        })
    })
}

/// What the argument `what` of a Credentials export takes.
fn shape_of(what: &str) -> &'static str {
    match what {
        "scope" => "{kind, id}",
        "scopes" => "[{kind, id}]",
        "binding" => "{account, scopeHmac, kid, nameHmac, version}",
        "content" => {
            "{type: \"value\", value, sessions}, {type: \"connection\", publicFields, secretFields, sessions}, {type: \"names\", list} or {type: \"tools\", tools}"
        }
        "list" => {
            "{entries: [{reference, service, description, scopes}], defaults: [{service, reference, groupId}]}"
        }
        "tools" => "{tools: [{id, on, scopes, name, command, text}], rules: […]}",
        "publicFields" | "secretFields" => "[{name, value}]",
        "statement" => {
            "{type: \"row\", row}, {type: \"manifest\", manifest}, {type: \"directory\", directory} or {type: \"grant\", grant}"
        }
        "device" => "{deviceId, devicePub}",
        "floor" => "{counter, hash}",
        "directory" | "manifest" | "row" | "previous" => "{statement, signature}",
        "a read's input" => {
            "{device, floor, grants, directory, refetch, scopeHmac, nameHmac, manifest, row, valueC1, nameC1}"
        }
        "input" => "{signer, index, floor, directory, scopes}",
        "changes" => "[{type, …}], each a change",
        "index" | "key" => "{kid, key}",
        "grant" => "{grantType, scope, scopeHmac, kid, dirCounter}",
        "view" | "before" | "after" => "{hosts, groups: [{groupId, hosts, repos}]}",
        _ => "what its export documents",
    }
}

fn cred_kind(name: &str) -> JsResult<crate::credentials::CredStatementKind> {
    use crate::credentials::CredStatementKind as K;
    Ok(match name {
        "row" => K::Row,
        "manifest" => K::Manifest,
        "directory" => K::Directory,
        "grant" => K::Grant,
        _ => return Err(bad("kind is row, manifest, directory or grant")),
    })
}

fn cred_text(name: &str) -> JsResult<crate::credentials::CredTextKind> {
    use crate::credentials::CredTextKind as K;
    Ok(match name {
        "value" => K::Value,
        "display_name" => K::DisplayName,
        _ => return Err(bad("kind is value or display_name")),
    })
}

fn cred_grant_type(name: &str) -> JsResult<crate::credentials::CredGrantType> {
    use crate::credentials::CredGrantType as T;
    Ok(match name {
        "index" => T::Index,
        "scope" => T::Scope,
        _ => return Err(bad("grantType is index or scope")),
    })
}

/// A named value's name rule (`credentials::cred_name_valid`).
#[wasm_bindgen(js_name = credNameValid)]
pub fn cred_name_valid(name: String) -> bool {
    crate::credentials::cred_name_valid(name)
}

/// A service's rule (`credentials::cred_service_valid`).
#[wasm_bindgen(js_name = credServiceValid)]
pub fn cred_service_valid(service: String) -> bool {
    crate::credentials::cred_service_valid(service)
}

/// A reference read by its rule: `{kind: "value" | "connection" | "names" |
/// "tools", service, key}` (`credentials::cred_reference`).
#[wasm_bindgen(js_name = credReference)]
pub fn cred_reference(reference: String) -> JsResult<JsValue> {
    ok(crate::credentials::cred_reference(reference))
}

/// The scopes a lookup takes, in order: `[{kind, id}]`, the repo's, the
/// group's, the host's, then `{kind: "global"}`
/// (`credentials::cred_read_order`).
#[wasm_bindgen(js_name = credReadOrder)]
pub fn cred_read_order(
    repo_key: Option<String>,
    group_id: Option<String>,
    host_id: Option<String>,
) -> JsResult<JsValue> {
    ok(crate::credentials::cred_read_order(
        repo_key, group_id, host_id,
    ))
}

/// `scope_hmac` (hex) of `scope` under the 32-byte index key; `scope` is
/// `{kind: "global"}` or `{kind: "host" | "group" | "repo", id}`
/// (`kind: "credential"`, `code: "malformed"` for one outside its rule).
#[wasm_bindgen(js_name = credScopeHmac)]
pub fn cred_scope_hmac(index_key: Vec<u8>, scope: JsValue) -> JsResult<String> {
    err(crate::credentials::cred_scope_hmac(
        index_key,
        from_js(scope, "scope")?,
    ))
}

/// `name_hmac` (hex) of a reference in a scope, under the 32-byte index
/// key.
#[wasm_bindgen(js_name = credNameHmac)]
pub fn cred_name_hmac(
    index_key: Vec<u8>,
    scope_hmac: String,
    reference: String,
) -> JsResult<String> {
    err(crate::credentials::cred_name_hmac(
        index_key, scope_hmac, reference,
    ))
}

/// A `c1.` text's associated data; `kind` `"value"` or `"display_name"`,
/// `binding` `{account, scopeHmac, kid, nameHmac, version}`.
#[wasm_bindgen(js_name = credAssociatedData)]
pub fn cred_associated_data(kind: String, binding: JsValue) -> JsResult<Vec<u8>> {
    err(crate::credentials::cred_associated_data(
        cred_text(&kind)?,
        from_js(binding, "binding")?,
    ))
}

/// The sealed JSON of what the row named `reference` in `scope` holds
/// (`credentials::cred_content_json`). `content` is `{type: "value",
/// value, sessions}`, `{type: "connection", publicFields, secretFields,
/// sessions}` (fields `[{name, value}]`), `{type: "names", list}` (`list`
/// `{entries: [{reference, service, description, scopes}], defaults:
/// [{service, reference, groupId}]}`) or `{type: "tools", tools}` (`tools`
/// `{tools: [{id, on, scopes, name, command, text}], rules: […]}`);
/// `sessions` is `[]` for a row for every session.
#[wasm_bindgen(js_name = credContentJson)]
pub fn cred_content_json(reference: String, scope: JsValue, content: JsValue) -> JsResult<String> {
    err(crate::credentials::cred_content_json(
        reference,
        from_js(scope, "scope")?,
        from_js(content, "content")?,
    ))
}

/// A sealed value's JSON read strictly: the content
/// (`credentials::cred_content_parse`).
#[wasm_bindgen(js_name = credContentParse)]
pub fn cred_content_parse(json: String) -> JsResult<JsValue> {
    ok(crate::credentials::cred_content_parse(json))
}

/// Seals what the row named `reference` in `scope` holds, under the scope
/// key: the `c1.` text.
#[wasm_bindgen(js_name = credSealValue)]
pub fn cred_seal_value(
    scope_key: Vec<u8>,
    binding: JsValue,
    reference: String,
    scope: JsValue,
    content: JsValue,
) -> JsResult<String> {
    err(crate::credentials::cred_seal_value(
        scope_key,
        from_js(binding, "binding")?,
        reference,
        from_js(scope, "scope")?,
        from_js(content, "content")?,
    ))
}

/// `credSealValue` with a given nonce (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = credSealValueWithNonce)]
pub fn cred_seal_value_with_nonce(
    scope_key: Vec<u8>,
    binding: JsValue,
    reference: String,
    scope: JsValue,
    content: JsValue,
    nonce: Vec<u8>,
) -> JsResult<String> {
    err(crate::credentials::cred_seal_value_with_nonce(
        scope_key,
        from_js(binding, "binding")?,
        reference,
        from_js(scope, "scope")?,
        from_js(content, "content")?,
        nonce,
    ))
}

/// Opens the value of the row named `reference` in `scope` under the scope
/// key: its content.
#[wasm_bindgen(js_name = credOpenValue)]
pub fn cred_open_value(
    scope_key: Vec<u8>,
    binding: JsValue,
    reference: String,
    scope: JsValue,
    text: String,
) -> JsResult<JsValue> {
    ok(crate::credentials::cred_open_value(
        scope_key,
        from_js(binding, "binding")?,
        reference,
        from_js(scope, "scope")?,
        text,
    ))
}

/// Seals a row's display name (its reference in its own spelling) under
/// the scope key: the `c1.` text.
#[wasm_bindgen(js_name = credSealName)]
pub fn cred_seal_name(scope_key: Vec<u8>, binding: JsValue, reference: String) -> JsResult<String> {
    err(crate::credentials::cred_seal_name(
        scope_key,
        from_js(binding, "binding")?,
        reference,
    ))
}

/// `credSealName` with a given nonce (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = credSealNameWithNonce)]
pub fn cred_seal_name_with_nonce(
    scope_key: Vec<u8>,
    binding: JsValue,
    reference: String,
    nonce: Vec<u8>,
) -> JsResult<String> {
    err(crate::credentials::cred_seal_name_with_nonce(
        scope_key,
        from_js(binding, "binding")?,
        reference,
        nonce,
    ))
}

/// Opens a row's display name under the scope key: the reference as it
/// was written.
#[wasm_bindgen(js_name = credOpenName)]
pub fn cred_open_name(scope_key: Vec<u8>, binding: JsValue, text: String) -> JsResult<String> {
    err(crate::credentials::cred_open_name(
        scope_key,
        from_js(binding, "binding")?,
        text,
    ))
}

/// The entry of `list` that holds `reference` in `scope`, or undefined
/// (`credentials::cred_names_entry`).
#[wasm_bindgen(js_name = credNamesEntry)]
pub fn cred_names_entry(list: JsValue, reference: String, scope: JsValue) -> JsResult<JsValue> {
    ok(crate::credentials::cred_names_entry(
        from_js(list, "list")?,
        reference,
        from_js(scope, "scope")?,
    ))
}

/// Whether `word` is a named value of `list`
/// (`credentials::cred_names_has_name`).
#[wasm_bindgen(js_name = credNamesHasName)]
pub fn cred_names_has_name(list: JsValue, word: String) -> JsResult<bool> {
    err(crate::credentials::cred_names_has_name(
        from_js(list, "list")?,
        word,
    ))
}

/// What `service` alone means by `list` for a session of `groupId`:
/// `{groupDefault, defaultEverywhere, credentials, only}`
/// (`credentials::cred_names_service_alone`).
#[wasm_bindgen(js_name = credNamesServiceAlone)]
pub fn cred_names_service_alone(
    list: JsValue,
    service: String,
    group_id: Option<String>,
) -> JsResult<JsValue> {
    ok(crate::credentials::cred_names_service_alone(
        from_js(list, "list")?,
        service,
        group_id,
    ))
}

/// The agent tools an argument carries, `undefined` or `null` for no row.
fn js_tools(tools: JsValue) -> JsResult<Option<crate::credentials::CredAgentTools>> {
    if tools.is_undefined() || tools.is_null() {
        return Ok(None);
    }
    from_js(tools, "tools").map(Some)
}

/// The built-in agent tools: `[{id, kind: "tool" | "rule", name, command,
/// text, on}]` (`credentials::cred_tools_built_in`).
#[wasm_bindgen(js_name = credToolsBuiltIn)]
pub fn cred_tools_built_in() -> JsResult<JsValue> {
    to_js(&crate::credentials::cred_tools_built_in())
}

/// Every agent tool in the order agents see, of a row (`{tools, rules}`) or
/// of none: `[{id, kind, builtIn, textChanged, on, scopes, name, command,
/// text}]` (`credentials::cred_tools_effective`).
#[wasm_bindgen(js_name = credToolsEffective)]
pub fn cred_tools_effective(tools: JsValue) -> JsResult<JsValue> {
    ok(crate::credentials::cred_tools_effective(js_tools(tools)?))
}

/// The bytes of the texts that are on (`credentials::cred_tools_total`).
#[wasm_bindgen(js_name = credToolsTotal)]
pub fn cred_tools_total(tools: JsValue) -> JsResult<u32> {
    err(crate::credentials::cred_tools_total(js_tools(tools)?))
}

/// Why the agent tools can't be saved, `{code, kind, index}`, or null
/// (`credentials::cred_tools_check`).
#[wasm_bindgen(js_name = credToolsCheck)]
pub fn cred_tools_check(tools: JsValue) -> JsResult<JsValue> {
    let tools = from_js(tools, "tools")?;
    to_js(&crate::credentials::cred_tools_check(tools))
}

/// Why an MCP server can't be saved, `{code, member, name}`, or null; the
/// fields as a connection's, `[{name, value}]`
/// (`credentials::cred_mcp_check`).
#[wasm_bindgen(js_name = credMcpCheck)]
pub fn cred_mcp_check(
    name: String,
    public_fields: JsValue,
    secret_fields: JsValue,
) -> JsResult<JsValue> {
    to_js(&crate::credentials::cred_mcp_check(
        name,
        from_js(public_fields, "publicFields")?,
        from_js(secret_fields, "secretFields")?,
    ))
}

/// The name agents see an MCP server by
/// (`credentials::cred_mcp_agent_name`).
#[wasm_bindgen(js_name = credMcpAgentName)]
pub fn cred_mcp_agent_name(name: String) -> String {
    crate::credentials::cred_mcp_agent_name(name)
}

/// An address as typed, split: `{url, query, refusal}`
/// (`credentials::cred_mcp_split_address`).
#[wasm_bindgen(js_name = credMcpSplitAddress)]
pub fn cred_mcp_split_address(address: String) -> JsResult<JsValue> {
    to_js(&crate::credentials::cred_mcp_split_address(address))
}

/// The servers of pasted settings: `{servers: [{name, nameRefusal,
/// publicFields, secretFields, refusal}], refusal}`
/// (`credentials::cred_mcp_read_pasted`).
#[wasm_bindgen(js_name = credMcpReadPasted)]
pub fn cred_mcp_read_pasted(text: String) -> JsResult<JsValue> {
    to_js(&crate::credentials::cred_mcp_read_pasted(text))
}

/// SHA-256 (hex) of a `c1.` text.
#[wasm_bindgen(js_name = credCtHash)]
pub fn cred_ct_hash(text: String) -> String {
    crate::credentials::cred_ct_hash(text)
}

/// SHA-256 (hex) of a statement's bytes.
#[wasm_bindgen(js_name = credStatementHash)]
pub fn cred_statement_hash(statement: Vec<u8>) -> String {
    crate::credentials::cred_statement_hash(statement)
}

/// A statement's exact bytes from `{type: "row", row: {…}}`, `{type:
/// "manifest", manifest}`, `{type: "directory", directory}` or `{type:
/// "grant", grant}` (counters and versions numbers or bigints).
#[wasm_bindgen(js_name = credStatementEncode)]
pub fn cred_statement_encode(statement: JsValue) -> JsResult<Vec<u8>> {
    err(crate::credentials::cred_statement_encode(from_js(
        statement,
        "statement",
    )?))
}

/// A statement's strict parse: the same shape `credStatementEncode` takes,
/// counters and versions as bigints.
#[wasm_bindgen(js_name = credStatementParse)]
pub fn cred_statement_parse(kind: String, statement: Vec<u8>) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_statement_parse(
        cred_kind(&kind)?,
        statement,
    ))
}

/// A statement verified against `log` in the design's order; `device`
/// `{deviceId, devicePub}` (required for a grant) or null, `valueC1` the
/// row's value text or null.
/// Throws `kind: "credential"` with the class as `code` and the reason as
/// `detail`.
#[wasm_bindgen(js_name = verifyCredStatement)]
pub fn verify_cred_statement(
    log: &MembershipLog,
    kind: String,
    statement: Vec<u8>,
    signature: Vec<u8>,
    device: JsValue,
    value_c1: Option<String>,
) -> JsResult<JsValue> {
    let device = if device.is_null() || device.is_undefined() {
        None
    } else {
        Some(from_js(device, "device")?)
    };
    ok_big(crate::credentials::verify_cred_statement(
        log.0.clone(),
        cred_kind(&kind)?,
        statement,
        signature,
        device,
        value_c1,
    ))
}

/// A grant's parse, signer, signature and account for any device: the
/// Station's check of the grants it stores (never a host's read).
#[wasm_bindgen(js_name = verifyCredGrantAnyDevice)]
pub fn verify_cred_grant_any_device(
    log: &MembershipLog,
    statement: Vec<u8>,
    signature: Vec<u8>,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::verify_cred_grant_any_device(
        log.0.clone(),
        statement,
        signature,
    ))
}

/// `atem cred get`'s exit code for a refusal code (undefined if unknown).
#[wasm_bindgen(js_name = credRefusalExit)]
pub fn cred_refusal_exit(code: String) -> Option<u8> {
    crate::credentials::cred_refusal_exit(code)
}

/// A grant's HPKE `info`; `grantType` `"index"` or `"scope"`, `device`
/// `{deviceId, devicePub}`.
#[wasm_bindgen(js_name = credGrantInfo)]
pub fn cred_grant_info(
    account: String,
    grant_type: String,
    device: JsValue,
    kid: String,
    scope_hmac: Option<String>,
) -> JsResult<Vec<u8>> {
    err(crate::credentials::cred_grant_info(
        account,
        cred_grant_type(&grant_type)?,
        from_js(device, "device")?,
        kid,
        scope_hmac,
    ))
}

/// Seals a 32-byte key to the host's (authenticated) device key:
/// `{encappedKey, ciphertext, sealedHash}`.
#[wasm_bindgen(js_name = credSealGrant)]
pub fn cred_seal_grant(
    account: String,
    grant_type: String,
    device: JsValue,
    kid: String,
    scope_hmac: Option<String>,
    key: Vec<u8>,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_seal_grant(
        account,
        cred_grant_type(&grant_type)?,
        from_js(device, "device")?,
        kid,
        scope_hmac,
        key,
    ))
}

/// `credSealGrant` with the ephemeral `DeriveKeyPair(ikmE)` (vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = credSealGrantWithIkm)]
pub fn cred_seal_grant_with_ikm(
    account: String,
    grant_type: String,
    device: JsValue,
    kid: String,
    scope_hmac: Option<String>,
    key: Vec<u8>,
    ikm_e: Vec<u8>,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_seal_grant_with_ikm(
        account,
        cred_grant_type(&grant_type)?,
        from_js(device, "device")?,
        kid,
        scope_hmac,
        key,
        ikm_e,
    ))
}

/// The floor `{counter, hash}` after a grant's `dirCounter` (a bigint).
#[wasm_bindgen(js_name = credFloorAfterGrant)]
pub fn cred_floor_after_grant(floor: JsValue, dir_counter: u64) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_floor_after_grant(
        from_js(floor, "floor")?,
        dir_counter,
    ))
}

/// The floor after a directory at `counter` (a bigint) with SHA-256
/// `hash`, or throws `code: "mismatch"`.
#[wasm_bindgen(js_name = credFloorAcceptDirectory)]
pub fn cred_floor_accept_directory(
    floor: JsValue,
    counter: u64,
    hash: String,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_floor_accept_directory(
        from_js(floor, "floor")?,
        counter,
        hash,
    ))
}

/// A directory `{statement, signature}` verified, then against `floor`:
/// `{directory, floor}`.
#[wasm_bindgen(js_name = credCheckDirectory)]
pub fn cred_check_directory(
    log: &MembershipLog,
    floor: JsValue,
    directory: JsValue,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_check_directory(
        log.0.clone(),
        from_js(floor, "floor")?,
        from_js(directory, "directory")?,
    ))
}

/// A manifest `{statement, signature}` verified, then against the pin of
/// the directory `{statement, signature}`, itself verified again against
/// the log and `floor` (the floor recorded when `credCheckDirectory`
/// accepted it): `{type: "pinned" | "above_pin", manifest}`.
#[wasm_bindgen(js_name = credCheckManifest)]
pub fn cred_check_manifest(
    log: &MembershipLog,
    floor: JsValue,
    directory: JsValue,
    scope_hmac: String,
    manifest: JsValue,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_check_manifest(
        log.0.clone(),
        from_js(floor, "floor")?,
        from_js(directory, "directory")?,
        scope_hmac,
        from_js(manifest, "manifest")?,
    ))
}

/// A row `{statement, signature}` verified with its value's text, then
/// against its manifest pinned by its directory (both `{statement,
/// signature}`, verified again here against the log and `floor`) and the
/// display name's text.
#[wasm_bindgen(js_name = credCheckRow)]
#[allow(clippy::too_many_arguments)]
pub fn cred_check_row(
    log: &MembershipLog,
    floor: JsValue,
    directory: JsValue,
    scope_hmac: String,
    manifest: JsValue,
    name_hmac: String,
    row: JsValue,
    value_c1: String,
    name_c1: String,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_check_row(
        log.0.clone(),
        from_js(floor, "floor")?,
        from_js(directory, "directory")?,
        scope_hmac,
        from_js(manifest, "manifest")?,
        name_hmac,
        from_js(row, "row")?,
        value_c1,
        name_c1,
    ))
}

/// Every check of "Reading" over one read's statements (`{device, floor,
/// grants, directory, refetch, scopeHmac, nameHmac, manifest, row, valueC1,
/// nameC1}`): `{exit, code, reason, row, floor}`.
#[wasm_bindgen(js_name = credCheckRead)]
pub fn cred_check_read(log: &MembershipLog, input: JsValue) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_check_read(
        log.0.clone(),
        from_js(input, "a read's input")?,
    ))
}

/// An Anthropic key's rule.
#[wasm_bindgen(js_name = credKeyValid)]
pub fn cred_key_valid(value: String) -> bool {
    crate::credentials::cred_key_valid(value)
}

/// `ANTHROPIC_BASE_URL`'s rule.
#[wasm_bindgen(js_name = credBaseUrlValid)]
pub fn cred_base_url_valid(value: String) -> bool {
    crate::credentials::cred_base_url_valid(value)
}

/// The upstream without `ANTHROPIC_BASE_URL`.
#[wasm_bindgen(js_name = credDefaultUpstream)]
pub fn cred_default_upstream() -> String {
    crate::credentials::cred_default_upstream()
}

/// The base URL without `OPENAI_BASE_URL` (`/v1` included).
#[wasm_bindgen(js_name = credDefaultOpenaiBaseUrl)]
pub fn cred_default_openai_base_url() -> String {
    crate::credentials::cred_default_openai_base_url()
}

/// Throws `code: "counter_refused"` unless a manager may sign `counter`
/// (bigints) above the highest it can verify.
#[wasm_bindgen(js_name = credCheckCounter)]
pub fn cred_check_counter(highest_verified: u64, counter: u64) -> JsResult<()> {
    err(crate::credentials::cred_check_counter(
        highest_verified,
        counter,
    ))
}

/// A takeover's first counter (a bigint).
#[wasm_bindgen(js_name = credTakeoverCounter)]
pub fn cred_takeover_counter(highest_read: u64) -> JsResult<u64> {
    err(crate::credentials::cred_takeover_counter(highest_read))
}

/// A credential statement waiting for its signature
/// (`credentials::CredStatementRequest`): an immutable handle on the
/// statement the core checked against the log as its signer. A key that
/// answers later signs `signRequest().input` after the owner's fresh
/// confirmation and hands the signature to `finish`.
#[wasm_bindgen]
pub struct CredStatementRequest(crate::credentials::CredStatementRequest);

#[wasm_bindgen]
impl CredStatementRequest {
    #[wasm_bindgen(constructor)]
    pub fn new(
        log: &MembershipLog,
        kind: String,
        statement: Vec<u8>,
        signer: String,
        key_id: String,
    ) -> JsResult<CredStatementRequest> {
        Ok(CredStatementRequest(err(
            crate::credentials::CredStatementRequest::build(
                &log.0,
                cred_kind(&kind)?,
                &statement,
                &signer,
                key_id,
            ),
        )?))
    }

    /// `{keyId, purpose: "credentials", freshConfirmation: true, label,
    /// input, bodyJson: null}`.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }

    /// The held statement's fields.
    pub fn statement(&self) -> JsResult<JsValue> {
        to_js_big(&self.0.statement())
    }

    /// The held statement's exact bytes.
    #[wasm_bindgen(js_name = statementBytes)]
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.0.statement_bytes()
    }

    /// The signature, normalized to low S, once it verifies over the held
    /// statement under the signer's key.
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<Vec<u8>> {
        err(self.0.finish(signature))
    }
}

/// A credential statement signed at once with a key of a software store
/// (tests and tools: a manager's key is never a software key).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signCredStatement)]
pub fn sign_cred_statement(
    store: &SoftwareKeyStore,
    log: &MembershipLog,
    kind: String,
    statement: Vec<u8>,
    signer: String,
    key_id: String,
) -> JsResult<Vec<u8>> {
    err(crate::credentials::sign_cred_statement_with(
        &*store.0,
        &log.0,
        cred_kind(&kind)?,
        &statement,
        &signer,
        key_id,
    ))
}

fn byte_arrays(arrays: Vec<js_sys::Uint8Array>) -> Vec<Vec<u8>> {
    arrays.iter().map(js_sys::Uint8Array::to_vec).collect()
}

fn js_byte_arrays(arrays: Vec<Vec<u8>>) -> js_sys::Array {
    arrays
        .iter()
        .map(|bytes| JsValue::from(js_sys::Uint8Array::from(bytes.as_slice())))
        .collect()
}

/// One commit of credential writes (`credentials::CredCommit`): an
/// immutable handle on the rows the core sealed and the statements it
/// built from the state the app holds and a list of changes. The core
/// says which confirmation the commit asks: `signRequests()` carry purpose
/// `"credentials_routine"` (no confirmation) only for a commit that gives a
/// connection a new secret (no MCP server's, its committed row given, its
/// public fields and its sessions unchanged), takes ended sessions away,
/// only adds connections' entries with no scope to the list of names, or
/// only ticks the agent tools or one MCP server, else `"credentials"` (a
/// fresh confirmation).
#[wasm_bindgen]
pub struct CredCommit(crate::credentials::CredCommit);

#[wasm_bindgen]
impl CredCommit {
    /// `input` is `{signer, index: {kid, key}, floor, directory, scopes:
    /// [{scope, key: {kid, key}, manifest, rows: [{row, valueC1,
    /// nameC1}]}]}` (`directory` undefined for an account with none yet);
    /// `changes` is a list of `{type: "put", scope, reference, content}`,
    /// `{type: "delete", scope, reference}`, `{type: "add_scope", scope,
    /// key}`, `{type: "delete_scope", scope}`, `{type: "new_key", scope,
    /// key}`, `{type: "new_index_key", key}`, `{type: "names", list}`,
    /// `{type: "tools", tools}` and `{type: "remove_sessions", scope,
    /// reference, sessions}`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        log: &MembershipLog,
        input: JsValue,
        changes: JsValue,
        key_id: String,
    ) -> JsResult<CredCommit> {
        Ok(CredCommit(err(crate::credentials::CredCommit::build(
            &log.0,
            from_js(input, "input")?,
            from_js(changes, "changes")?,
            key_id,
            None,
        ))?))
    }

    /// `new` with given nonces (known-answer vectors only).
    #[cfg(feature = "test-vectors")]
    #[wasm_bindgen(js_name = withNonces)]
    pub fn with_nonces(
        log: &MembershipLog,
        input: JsValue,
        changes: JsValue,
        key_id: String,
        nonces: Vec<js_sys::Uint8Array>,
    ) -> JsResult<CredCommit> {
        Ok(CredCommit(err(crate::credentials::CredCommit::build(
            &log.0,
            from_js(input, "input")?,
            from_js(changes, "changes")?,
            key_id,
            Some(byte_arrays(nonces)),
        ))?))
    }

    /// `"routine"` or `"fresh"`.
    pub fn confirmation(&self) -> JsResult<JsValue> {
        to_js(&self.0.confirmation())
    }

    /// The rows written: `[{scope, scopeHmac, nameHmac, valueC1, nameC1,
    /// statement}]`.
    pub fn rows(&self) -> JsResult<JsValue> {
        to_js(&self.0.rows())
    }

    /// The rows deleted: `[{scopeHmac, nameHmac}]`.
    #[wasm_bindgen(js_name = deletedRows)]
    pub fn deleted_rows(&self) -> JsResult<JsValue> {
        to_js(&self.0.deleted_rows())
    }

    /// The touched scopes' next manifests (`Uint8Array`s).
    pub fn manifests(&self) -> js_sys::Array {
        js_byte_arrays(self.0.manifests())
    }

    /// The `scope_hmac`s the new directory no longer holds, their rows gone
    /// with them: the scopes deleted, and with a new index key every one of
    /// the directory before (the scopes that stay are written under their
    /// new `scope_hmac`).
    #[wasm_bindgen(js_name = deletedScopes)]
    pub fn deleted_scopes(&self) -> Vec<String> {
        self.0.deleted_scopes()
    }

    /// The next directory.
    pub fn directory(&self) -> Vec<u8> {
        self.0.directory()
    }

    /// The keys this commit made: `[{grantType, scope, scopeHmac, kid,
    /// dirCounter}]`.
    pub fn grants(&self) -> JsResult<JsValue> {
        to_js_big(&self.0.grants())
    }

    /// What the commit puts into the Station's request, in bytes, its
    /// grants to every host they may go to included: at most 15 MiB.
    pub fn size(&self) -> u32 {
        self.0.size()
    }

    /// Every statement to sign (`Uint8Array`s), in order: the rows, the
    /// manifests, the directory.
    pub fn statements(&self) -> js_sys::Array {
        js_byte_arrays(self.0.statements())
    }

    /// One `{keyId, purpose, freshConfirmation, label, input, bodyJson:
    /// null}` per statement of `statements()`.
    #[wasm_bindgen(js_name = signRequests)]
    pub fn sign_requests(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_requests())
    }

    /// The signed statements `[{statement, signature}]`, in the order of
    /// `statements()`, once every signature verifies.
    pub fn finish(&self, signatures: Vec<js_sys::Uint8Array>) -> JsResult<JsValue> {
        ok(self.0.finish(byte_arrays(signatures)))
    }
}

/// A commit signed at once with a key of a software store (tests and
/// tools: a manager's key is never a software key): `[{statement,
/// signature}]`.
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signCredCommit)]
pub fn sign_cred_commit(store: &SoftwareKeyStore, commit: &CredCommit) -> JsResult<JsValue> {
    ok(commit.0.sign_through(&*store.0))
}

/// A host lock statement read strictly (`host_lock::host_lock_parse`):
/// `{account, signer, hostId, counter, locked, auto, time}`, `counter` and
/// `time` bigints. Throws `kind: "credential"`, `code: "malformed"`.
#[wasm_bindgen(js_name = hostLockParse)]
pub fn host_lock_parse(statement: Vec<u8>) -> JsResult<JsValue> {
    ok_big(crate::host_lock::host_lock_parse(statement))
}

/// A Station's check of a host lock statement against `log`
/// (`host_lock::verify_host_lock`); `heldCounter` a bigint (0n when none
/// is held): the statement's counter is exactly one above it. The
/// statement's fields, or throws `kind: "credential"` with the class as
/// `code`.
#[wasm_bindgen(js_name = verifyHostLock)]
pub fn verify_host_lock(
    log: &MembershipLog,
    statement: Vec<u8>,
    signature: Vec<u8>,
    held_counter: u64,
) -> JsResult<JsValue> {
    ok_big(crate::host_lock::verify_host_lock(
        log.0.clone(),
        statement,
        signature,
        held_counter,
    ))
}

/// A custodian's check of the host lock statement it read from a Station
/// (`host_lock::verify_host_lock_for_custodian`); `highestSeen` a bigint,
/// the highest counter this custodian has seen for the host (0n when
/// none): the statement's counter isn't below it.
#[wasm_bindgen(js_name = verifyHostLockForCustodian)]
pub fn verify_host_lock_for_custodian(
    log: &MembershipLog,
    statement: Vec<u8>,
    signature: Vec<u8>,
    highest_seen: u64,
) -> JsResult<JsValue> {
    ok_big(crate::host_lock::verify_host_lock_for_custodian(
        log.0.clone(),
        statement,
        signature,
        highest_seen,
    ))
}

/// The host's own check of a host lock statement
/// (`host_lock::verify_host_lock_for_host`), at the log's committed head
/// whatever its state; `appliedCounter` a bigint (0n when it applied
/// none).
#[wasm_bindgen(js_name = verifyHostLockForHost)]
pub fn verify_host_lock_for_host(
    log: &MembershipLog,
    statement: Vec<u8>,
    signature: Vec<u8>,
    host_id: String,
    applied_counter: u64,
) -> JsResult<JsValue> {
    ok_big(crate::host_lock::verify_host_lock_for_host(
        log.0.clone(),
        statement,
        signature,
        host_id,
        applied_counter,
    ))
}

/// A host lock statement waiting for its signature
/// (`host_lock::HostLockRequest`): an immutable handle on the next
/// statement of a host, its counter set by the core. The core checks
/// `previous` itself and says which confirmation the statement asks:
/// `signRequest()` carries purpose `"host_lock_routine"` (no confirmation)
/// when no flag moves toward access against `previous`, else `"host_lock"`
/// (a fresh confirmation); after a `previous` that can't be checked (its
/// signer isn't a current manager with a P-256 key), `"host_lock"` for
/// every statement but `locked` set with `auto` clear.
#[wasm_bindgen]
pub struct HostLockRequest(crate::host_lock::HostLockRequest);

#[wasm_bindgen]
impl HostLockRequest {
    /// `time` in ms (a number); `previous` the host's newest statement as
    /// a Station gave it, `{statement, signature}` (two `Uint8Array`s,
    /// passed through unverified and unparsed), or null when the host has
    /// none.
    #[wasm_bindgen(constructor)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        log: &MembershipLog,
        signer: String,
        host_id: String,
        locked: bool,
        auto: bool,
        time: f64,
        previous: JsValue,
        key_id: String,
    ) -> JsResult<HostLockRequest> {
        let previous: Option<crate::credentials::CredSigned> =
            if previous.is_null() || previous.is_undefined() {
                None
            } else {
                Some(from_js(previous, "previous")?)
            };
        Ok(HostLockRequest(err(
            crate::host_lock::HostLockRequest::build(
                &log.0,
                &signer,
                &host_id,
                locked,
                auto,
                ms(time)?,
                previous.as_ref(),
                key_id,
            ),
        )?))
    }

    /// `"routine"` or `"fresh"`.
    pub fn confirmation(&self) -> JsResult<JsValue> {
        to_js(&self.0.confirmation())
    }

    /// `{keyId, purpose: "host_lock_routine" | "host_lock",
    /// freshConfirmation, label, input, bodyJson: null}`.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }

    /// The held statement's fields (`counter` and `time` bigints).
    pub fn statement(&self) -> JsResult<JsValue> {
        to_js_big(&self.0.statement())
    }

    /// The held statement's exact bytes.
    #[wasm_bindgen(js_name = statementBytes)]
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.0.statement_bytes()
    }

    /// The signature, normalized to low S, once it verifies over the held
    /// statement under the signer's key.
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<Vec<u8>> {
        err(self.0.finish(signature))
    }
}

/// A host lock statement signed at once with a key of a software store
/// (tests and tools: a manager's key is never a software key): the
/// signature.
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signHostLock)]
pub fn sign_host_lock(store: &SoftwareKeyStore, request: &HostLockRequest) -> JsResult<Vec<u8>> {
    err(request.0.sign_through(&*store.0))
}

/// The index key of a committed directory, as a key to grant
/// (`credentials::cred_key_to_grant_index`).
#[wasm_bindgen(js_name = credKeyToGrantIndex)]
pub fn cred_key_to_grant_index(
    log: &MembershipLog,
    floor: JsValue,
    directory: JsValue,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_key_to_grant_index(
        log.0.clone(),
        from_js(floor, "floor")?,
        from_js(directory, "directory")?,
    ))
}

/// The key of `scope` at the kid a committed directory pins, as a key to
/// grant (`credentials::cred_key_to_grant_scope`).
#[wasm_bindgen(js_name = credKeyToGrantScope)]
pub fn cred_key_to_grant_scope(
    log: &MembershipLog,
    floor: JsValue,
    directory: JsValue,
    index: JsValue,
    scope: JsValue,
) -> JsResult<JsValue> {
    ok_big(crate::credentials::cred_key_to_grant_scope(
        log.0.clone(),
        from_js(floor, "floor")?,
        from_js(directory, "directory")?,
        from_js(index, "index")?,
        from_js(scope, "scope")?,
    ))
}

/// Seals a key to one host and gives its grant's statement to sign:
/// `{sealed: {encappedKey, ciphertext, sealedHash}, statement}`
/// (`credentials::cred_grant_request`).
#[wasm_bindgen(js_name = credGrantRequest)]
pub fn cred_grant_request(
    log: &MembershipLog,
    signer: String,
    grant: JsValue,
    key: JsValue,
    device: JsValue,
) -> JsResult<JsValue> {
    ok(crate::credentials::cred_grant_request(
        log.0.clone(),
        signer,
        from_js(grant, "grant")?,
        from_js(key, "key")?,
        from_js(device, "device")?,
    ))
}

/// `credGrantRequest` with a given ephemeral (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = credGrantRequestWithIkm)]
pub fn cred_grant_request_with_ikm(
    log: &MembershipLog,
    signer: String,
    grant: JsValue,
    key: JsValue,
    device: JsValue,
    ikm_e: Vec<u8>,
) -> JsResult<JsValue> {
    ok(crate::credentials::cred_grant_request_with_ikm(
        log.0.clone(),
        signer,
        from_js(grant, "grant")?,
        from_js(key, "key")?,
        from_js(device, "device")?,
        ikm_e,
    ))
}

/// The grants a device list calls for: `[{hostId, scopes}]`; `view` is
/// `{hosts, groups: [{groupId, hosts, repos}]}`
/// (`credentials::cred_keys_called_for`).
#[wasm_bindgen(js_name = credKeysCalledFor)]
pub fn cred_keys_called_for(view: JsValue, scopes: JsValue) -> JsResult<JsValue> {
    ok(crate::credentials::cred_keys_called_for(
        from_js(view, "view")?,
        from_js(scopes, "scopes")?,
    ))
}

/// What a change of the device list calls for: `{indexKey, newKeys,
/// deleted}` (`credentials::cred_change_calls_for`).
#[wasm_bindgen(js_name = credChangeCallsFor)]
pub fn cred_change_calls_for(
    before: JsValue,
    after: JsValue,
    scopes: JsValue,
) -> JsResult<JsValue> {
    ok(crate::credentials::cred_change_calls_for(
        from_js(before, "before")?,
        from_js(after, "after")?,
        from_js(scopes, "scopes")?,
    ))
}

// --------------------------------------------------------- host work

/// A task's one `result_id` (host-work-v1 §11.5): the shared core's
/// `UUIDv5(NAMESPACE_OID, "result:" + taskId)`.
#[wasm_bindgen(js_name = hostWorkResultId)]
pub fn host_work_result_id(task_id: String) -> String {
    crate::host_work::host_work_result_id(task_id)
}

/// One session descriptor (session-v1 §4) as the registry reads it:
/// `null` when a v1 field is broken, else its `SessionInfo`, the optional
/// fields (`model`, `models`, `signIn`, `lastMessage`) as read, a value the
/// core doesn't know read as absent.
#[wasm_bindgen(js_name = sessionDescriptorRead)]
pub fn session_descriptor_read(descriptor_json: String) -> JsResult<JsValue> {
    to_js(&crate::connection::session_descriptor_read(descriptor_json))
}

/// Whether the shared core's strict reader takes a whole host-work request
/// (what `sendJson` seals).
#[wasm_bindgen(js_name = hostWorkRequestValid)]
pub fn host_work_request_valid(message_json: String) -> bool {
    crate::host_work::host_work_request_valid(message_json)
}

/// What a client does after the host refused its hello with `errorJson`
/// (a refused connection's `errorJson`): its `next`, `{type, …}`; a `busy`
/// naming a recovery is `{type: "host_waits_for_recovery", entryHash,
/// effectiveAt}`, a host waiting for the account's recovery (#234 item 2);
/// a `busy` carrying `unknown_action` is `{type: "host_needs_update", seq,
/// action}`, a host whose list is held at an entry its Atem doesn't know
/// (designs/groups.md §8).
/// Throws `malformed` for what the connection would not read as a session
/// `error`.
#[wasm_bindgen(js_name = refusedNextStep)]
pub fn refused_next_step(error_json: String) -> JsResult<JsValue> {
    ok(crate::connection::refused_next_step(error_json))
}

/// Whether a `host_work_result`'s `data` reads strictly (no duplicate key)
/// and answers a whole host-work request: the connection's reader and
/// request correlation, not its channel binding (`attachment_gen`,
/// `channel_id`).
#[wasm_bindgen(js_name = hostWorkResultAnswers)]
pub fn host_work_result_answers(request_json: String, result_json: String) -> bool {
    crate::host_work::host_work_result_answers(request_json, result_json)
}

/// Whether a host listing `features` may be sent `work_interrupt` with
/// `rollback`: both `host.work` and `host.interrupt_rollback` listed
/// (owner decision 2026-12-15, for Astation's agreement). `sendJson`
/// refuses that request otherwise.
#[wasm_bindgen(js_name = hostWorkInterruptRollbackAllowed)]
pub fn host_work_interrupt_rollback_allowed(features: Vec<String>) -> bool {
    crate::host_work::host_work_interrupt_rollback_allowed(features)
}

/// Whether a host listing `features` takes a whole host-work request: the
/// core's reader, then `sendJson`'s feature check (its op's feature and
/// each gated form's own).
#[wasm_bindgen(js_name = hostWorkRequestAvailable)]
pub fn host_work_request_available(message_json: String, features: Vec<String>) -> bool {
    crate::host_work::host_work_request_available(message_json, features)
}

/// Whether a `work_interrupt` refusal's `detail` (`""` when it has none)
/// refuses only its `rollback` part (`rollback task refused: …`): the stop
/// alone would be served.
#[wasm_bindgen(js_name = hostWorkRollbackRefused)]
pub fn host_work_rollback_refused(detail: String) -> bool {
    crate::host_work::host_work_rollback_refused(detail)
}

/// The contract texts of a `work_interrupt` refused for its `rollback`
/// part: `{prefix, rollbackOfARollback, alreadyRolledBack}`.
#[wasm_bindgen(js_name = hostWorkRollbackRefusalTexts)]
pub fn host_work_rollback_refusal_texts() -> JsResult<JsValue> {
    to_js(&crate::host_work::host_work_rollback_refusal_texts())
}

// --------------------------------------------- items (v0.20.0; no host yet)

/// A safe integer that isn't a time.
fn count(v: f64, what: &str) -> JsResult<u64> {
    ms(v).map_err(|_| bad(&format!("{what} is a non-negative safe integer")))
}

/// The status with this wire name, itself; `null` for any other text.
#[wasm_bindgen(js_name = itemStatusRead)]
pub fn item_status_read(name: String) -> JsResult<JsValue> {
    to_js(&crate::items::item_status_read(name))
}

/// What holds of a status: `{name, inReceipt, message, task}`.
#[wasm_bindgen(js_name = itemStatusInfo)]
pub fn item_status_info(status: &str) -> JsResult<JsValue> {
    to_js(&crate::items::item_status_info(io_name(status, "status")?))
}

/// Whether an item of `kind` (`message`, `task`) with `status` is
/// finished: Completed or Cancelled, or, for a message, Consumed.
#[wasm_bindgen(js_name = itemFinished)]
pub fn item_finished(kind: &str, status: &str) -> JsResult<bool> {
    Ok(crate::items::item_finished(
        io_name(kind, "kind")?,
        io_name(status, "status")?,
    ))
}

/// The reason `text` beside `status`: `{text, kind, host?, k?, n?,
/// sessions, turnOver?}`, `kind` `unknown` for a text the table doesn't
/// hold there; `null` for a text that is no reason at all.
#[wasm_bindgen(js_name = itemReasonRead)]
pub fn item_reason_read(status: &str, text: String) -> JsResult<JsValue> {
    to_js(&crate::items::item_reason_read(
        io_name(status, "status")?,
        text,
    ))
}

/// An `item` object read strictly: `{id, kind, status, reason?, n, at,
/// content?}`.
#[wasm_bindgen(js_name = itemRead)]
pub fn item_read(item_json: String) -> JsResult<JsValue> {
    ok(crate::items::item_read(item_json))
}

/// Which of two statuses of one item on one host to keep: the one with
/// the higher `n`.
#[wasm_bindgen(js_name = itemReplaces)]
pub fn item_replaces(n: f64, held_n: f64) -> JsResult<bool> {
    Ok(crate::items::item_replaces(
        count(n, "n")?,
        count(held_n, "heldN")?,
    ))
}

/// Checks a whole `work_resume`, `work_done`, `message_publish`,
/// `work_cancel`, `work_query`, `message_query`, `work_interrupt`,
/// `activity_list`, `schedule_list`, `schedule_get`, `schedule_put` or
/// `schedule_act` request by the shared core's reader: throws `malformed`,
/// its `detail` why, for one the reader refuses.
#[wasm_bindgen(js_name = itemRequestCheck)]
pub fn item_request_check(message_json: String) -> JsResult<()> {
    err(crate::items::item_request_check(message_json))
}

/// Whether a host listing `features` is sent that request, one of the
/// twelve: false when the reader refuses it, else whether its feature is
/// listed: `host.work` for `work_resume`, `work_done`, `work_cancel`,
/// `work_query` and `work_interrupt`, `host.messages` for `message_publish`
/// and `message_query`, `host.activity` for `activity_list`,
/// `host.schedules` for the four of schedules; a `work_interrupt` with
/// `rollback` needs `host.interrupt_rollback` too.
#[wasm_bindgen(js_name = itemRequestAvailable)]
pub fn item_request_available(message_json: String, features: Vec<String>) -> bool {
    crate::items::item_request_available(message_json, features)
}

/// The answer to one of the twelve requests, from a `Family` event's
/// message: `{id, re, result}`, `result` `{type: "item", item}` (a request
/// that names an item: its status, a `message_query`'s with the message's
/// content when the host sends it), `{type: "activity", page: {entries,
/// next, more}}` (`activity_list`), `{type: "schedules", schedules}`
/// (`schedule_list`) or `{type: "schedule", schedule, detail?: {text,
/// runs}}` (`schedule_put`, `schedule_act`; with `detail` a
/// `schedule_get`).
#[wasm_bindgen(js_name = itemResultRead)]
pub fn item_result_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::items::item_result_read(message_json))
}

/// Whether a `host_work_result` message reads and answers one of the twelve
/// requests (both whole messages): the connection's reader and request
/// correlation, not its channel binding.
#[wasm_bindgen(js_name = itemResultAnswers)]
pub fn item_result_answers(request_json: String, result_json: String) -> bool {
    crate::items::item_result_answers(request_json, result_json)
}

/// One activity entry read strictly: `{seq, id, kind, groupId?,
/// scheduleId?, from, to, status, reason?, n, createdAt, changedAt}`, `to`
/// `{type: "host", hostId, sessions}` or `{type: "astation"}`.
#[wasm_bindgen(js_name = activityEntryRead)]
pub fn activity_entry_read(entry_json: String) -> JsResult<JsValue> {
    ok(crate::items::activity_entry_read(entry_json))
}

/// An `activity_changed` from a `Family` event's message: `{id, entry}`.
#[wasm_bindgen(js_name = activityChangedRead)]
pub fn activity_changed_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::items::activity_changed_read(message_json))
}

/// A `schedule` object read strictly: `{scheduleId, rev, sender, agent:
/// {provider, cwdLabel, session?}, text, everyMs, lengthMs, runMs, startsAt,
/// endsAt, state, asksRenewal, mayRenew, nextAt?, waits?: {dueAt, reason},
/// done, failed, missed, failures, last?: {taskId, dueAt, status, reason?,
/// at, answer?}, lastMissed?: {dueAt, reason}}`, `state` `{type: "active"}`,
/// `{type: "paused", reason}` or `{type: "ended", at, by}`, `by` `{type:
/// "time"}` or `{type: "member", deviceId}`.
#[wasm_bindgen(js_name = scheduleRead)]
pub fn schedule_read(schedule_json: String) -> JsResult<JsValue> {
    ok(crate::schedules::schedule_read(schedule_json))
}

/// A `schedule_changed` from a `Family` event's message: `{id, schedule}`,
/// the schedule's new state, whatever its `rev`.
#[wasm_bindgen(js_name = scheduleChangedRead)]
pub fn schedule_changed_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::schedules::schedule_changed_read(message_json))
}

/// Whether a schedule may have `text`.
#[wasm_bindgen(js_name = scheduleTextOk)]
pub fn schedule_text_ok(text: String) -> bool {
    crate::schedules::schedule_text_ok(text)
}

/// The limits of a schedule: `{everyMinMs, everyMaxMs, lengthMinMs,
/// lengthMaxMs, runMinMs, runMaxMs, startAheadMaxMs, textBytes, schedules}`.
#[wasm_bindgen(js_name = scheduleLimits)]
pub fn schedule_limits() -> JsResult<JsValue> {
    to_js(&crate::schedules::schedule_limits())
}

/// An address read by the splitting rule: `{type: "astation"}` or `{type:
/// "group", group, host?, repo?, session?}`.
#[wasm_bindgen(js_name = itemAddressParse)]
pub fn item_address_parse(text: String) -> JsResult<JsValue> {
    ok(crate::items::item_address_parse(text))
}

/// A group address's text from its parts (`undefined` for an absent
/// part).
#[wasm_bindgen(js_name = itemAddressFormat)]
pub fn item_address_format(
    group: String,
    host: Option<String>,
    repo: Option<String>,
    session: Option<String>,
) -> JsResult<String> {
    err(crate::items::item_address_format(
        group, host, repo, session,
    ))
}

/// A channel request's `target` naming one session (canonical JSON).
#[wasm_bindgen(js_name = itemTargetSession)]
pub fn item_target_session(
    account_id: String,
    atem_device_id: String,
    host_trust_gen: f64,
    session_id: String,
    process_gen: String,
) -> JsResult<String> {
    err(crate::items::item_target_session(
        account_id,
        atem_device_id,
        count(host_trust_gen, "hostTrustGen")?,
        session_id,
        process_gen,
    ))
}

/// A channel request's `target` naming a group on the host, with an
/// address's repo and session parts (`undefined` for an absent one;
/// canonical JSON).
#[wasm_bindgen(js_name = itemTargetGroup)]
pub fn item_target_group(
    account_id: String,
    atem_device_id: String,
    host_trust_gen: f64,
    group_id: String,
    repo: Option<String>,
    session: Option<String>,
) -> JsResult<String> {
    err(crate::items::item_target_group(
        account_id,
        atem_device_id,
        count(host_trust_gen, "hostTrustGen")?,
        group_id,
        repo,
        session,
    ))
}

// ------------------------------------------------------------ identity

/// [`crate::identity::atem_id_ok`].
#[wasm_bindgen(js_name = atemIdOk)]
pub fn atem_id_ok(id: String) -> bool {
    crate::identity::atem_id_ok(id)
}

/// [`crate::identity::display_name_check`]: `{displayName?, refused?, at?,
/// reason?}`.
#[wasm_bindgen(js_name = displayNameCheck)]
pub fn display_name_check(input: String) -> JsResult<JsValue> {
    to_js(&crate::identity::display_name_check(input))
}

// ------------------------------------------------------- files in chat

fn chat_file(v: JsValue) -> JsResult<crate::files::ChatFile> {
    io_js(
        v,
        &["fileId", "name", "size", "digest", "mediaType"],
        "a file",
    )
}

/// [`crate::files::chat_file_name`].
#[wasm_bindgen(js_name = chatFileName)]
pub fn chat_file_name(name: String) -> String {
    crate::files::chat_file_name(name)
}

/// The field of `file` (`{fileId, name, size, digest, mediaType}`) that
/// breaks its rule, by its name on the wire (`file_id`, `name`, `size`,
/// `digest`, `media_type`); `undefined` when it may be sent. A `size` that
/// isn't a non-negative safe integer throws.
#[wasm_bindgen(js_name = chatFileCheck)]
pub fn chat_file_check(file: JsValue) -> JsResult<Option<String>> {
    Ok(crate::files::chat_file_check(chat_file(file)?))
}

/// `{fileBytes, files, pieceBytes}`.
#[wasm_bindgen(js_name = chatFileLimits)]
pub fn chat_file_limits() -> JsResult<JsValue> {
    to_js(&crate::files::chat_file_limits())
}

// ------------------------------------------------- questions and plans

/// An `approval_request` from a `session` event's `json`: `{approvalId,
/// sessionId, processGen, tool, summary, createdAt, alwaysRules, questions,
/// plan}`; `questions` an array of `{header, question, multiSelect, options}`,
/// an option `{label, description}`; `questions` and `plan` `null` when there
/// is none.
#[wasm_bindgen(js_name = approvalRequestRead)]
pub fn approval_request_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::approvals::approval_request_read(message_json))
}

/// Why `answer` (`{options, text}`) can't be sent for `question` (of
/// `approvalRequestRead`): `"unknown_option"`, `"nothing"`, `"text_empty"`,
/// `"text_too_long"`, `"text_character"` or `"too_many"`, the first that
/// applies; `null`: it can.
#[wasm_bindgen(js_name = questionAnswerProblem)]
pub fn question_answer_problem(question: JsValue, answer: JsValue) -> JsResult<JsValue> {
    let question = serde_wasm_bindgen::from_value(question)
        .map_err(|_| bad("question {header, question, multiSelect, options}"))?;
    let answer =
        serde_wasm_bindgen::from_value(answer).map_err(|_| bad("answer {options, text}"))?;
    to_js(&crate::approvals::question_answer_problem(question, answer))
}

// -------------------------------------------------- the machine's numbers

/// A `load` from a `Family` event's message: `{cpu, cpuLong, memory, disks}`,
/// `cpu` and `memory` `null` when not known, `disks` an object by session id.
#[wasm_bindgen(js_name = loadRead)]
pub fn load_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::load::load_read(message_json))
}

// ------------------------------------------------- the owner's commands

/// Why a text can't be run (`commands::command_text_problem`): `"empty"`,
/// `"too_long"`, `"control_character"`, `"hidden_character"`, `"other_space"`
/// or `"blank_after_backslash"`, the first that applies; `null`: it can.
#[wasm_bindgen(js_name = commandTextProblem)]
pub fn command_text_problem(text: String) -> JsResult<JsValue> {
    to_js(&crate::commands::command_text_problem(text))
}

/// Whether a prompt is a `!` command of the chat
/// (`commands::is_chat_command`).
#[wasm_bindgen(js_name = isChatCommand)]
pub fn is_chat_command(text: String) -> bool {
    crate::commands::is_chat_command(text)
}

/// A command statement read strictly (`commands::command_statement_read`):
/// `{account, signer, hostId, channelId, ageMs, runId, run}`, `run`
/// `{sessionId, processGen, text, inChat}` (`inChat`: a `!` command of the
/// chat, which the agent runs), or `null` for the switch.
#[wasm_bindgen(js_name = commandStatementRead)]
pub fn command_statement_read(statement: Vec<u8>) -> JsResult<JsValue> {
    ok(crate::commands::command_statement_read(statement))
}

/// A command statement waiting for its signature
/// (`commands::CommandRequest`): an immutable handle. A connection's
/// `commandsOnRequest`, `commandRunRequest` and `chatCommandRequest` make one.
#[wasm_bindgen]
pub struct CommandRequest(std::sync::Arc<crate::commands::CommandRequest>);

#[wasm_bindgen]
impl CommandRequest {
    /// For a statement given whole, as `commandStatementRead` returns it: for
    /// tests.
    #[wasm_bindgen(constructor)]
    pub fn new(log: &MembershipLog, statement: JsValue, key_id: String) -> JsResult<Self> {
        let fields = &[
            "account",
            "signer",
            "hostId",
            "channelId",
            "ageMs",
            "runId",
            "run",
        ];
        let statement = io_js(statement, fields, "statement")?;
        err(crate::commands::CommandRequest::new(
            log.0.clone(),
            statement,
            key_id,
        ))
        .map(CommandRequest)
    }

    /// `{keyId, purpose: "command", freshConfirmation: true, label, input,
    /// bodyJson: null}`.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }

    /// The held statement's fields: what the person reads and confirms.
    pub fn statement(&self) -> JsResult<JsValue> {
        to_js(&self.0.statement())
    }

    /// The held statement's exact bytes.
    #[wasm_bindgen(js_name = statementBytes)]
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.0.statement_bytes()
    }

    /// `{statement, signature}`, ready to send, once the signature verifies
    /// over the held statement under the signer's key (low S).
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<JsValue> {
        ok(self.0.finish(signature))
    }
}

/// A command statement signed at once with a key of a software store (tests
/// and tools: a device's key is never a software key): `{statement,
/// signature}`.
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signCommand)]
pub fn sign_command(store: &SoftwareKeyStore, request: &CommandRequest) -> JsResult<JsValue> {
    ok(request.0.sign_through(&*store.0))
}

/// A `commands`, `command`, `command_runs` or `command_text` from a `Family`
/// event's message (`commands::command_message_read`): `{type: "commands",
/// re, on}`, `{type: "command", re, sessionId, run}`, `{type:
/// "command_runs", re, sessionId, runs}` or `{type: "command_text", re,
/// runId, from, text, next}`, a run `{runId, deviceId, text, startedAt,
/// endedAt, elapsedMs, state, exitCode, size}`.
#[wasm_bindgen(js_name = commandMessageRead)]
pub fn command_message_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::commands::command_message_read(message_json))
}

// ------------------------------------------------------------ framing

#[wasm_bindgen(js_name = framingUnicodeVersion)]
pub fn framing_unicode_version() -> String {
    crate::framing::framing_unicode_version()
}

/// `{escaped, barsAdded}`.
#[wasm_bindgen(js_name = framingEscape)]
pub fn framing_escape(text: String) -> JsResult<JsValue> {
    to_js(&crate::framing::framing_escape(text))
}

#[wasm_bindgen(js_name = framingFoldsToMarker)]
pub fn framing_folds_to_marker(line: String) -> bool {
    crate::framing::framing_folds_to_marker(line)
}

/// A task's rendered size, as a JS number (`markJson` a host-work
/// `MarkTask` or `undefined`, `contextJson` a JSON array of host-work
/// `ContextSnapshot`s). A size-only preflight: compare it with 32,768, or
/// with 28,672 when the task has attachments or a mark. The host stays authoritative.
#[wasm_bindgen(js_name = framingCheckedLen)]
pub fn framing_checked_len(
    text: String,
    mark_json: Option<String>,
    context_json: String,
) -> JsResult<f64> {
    err(crate::framing::framing_checked_len(
        text,
        mark_json,
        context_json,
    ))
    .map(|n| n as f64)
}

/// The vectors' prompt rendered with a tag (`tagBits` a `BigInt`: 60 bits
/// don't fit a JS number). Never in a shipped package.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = framingRenderForVectors)]
pub fn framing_render_for_vectors(input_json: String, tag_bits: u64) -> JsResult<String> {
    err(crate::framing::framing_render_for_vectors(
        input_json, tag_bits,
    ))
}

// ------------------------------------------------------------ the log

#[wasm_bindgen]
pub struct MembershipLog(Arc<crate::log::MembershipLog>);

#[wasm_bindgen]
impl MembershipLog {
    pub fn verify(
        account_id: String,
        genesis_hash: String,
        entries: Vec<String>,
        now: JsValue,
    ) -> JsResult<MembershipLog> {
        Ok(MembershipLog(err(crate::log::MembershipLog::verify(
            account_id,
            genesis_hash,
            entries,
            clock(now)?,
        ))?))
    }
    /// The log from its durable snapshot, against the app's anchors.
    #[wasm_bindgen(js_name = fromStored)]
    pub fn from_stored(
        account_id: String,
        genesis_hash: String,
        stored_json: String,
        now: JsValue,
    ) -> JsResult<MembershipLog> {
        Ok(MembershipLog(err(crate::log::MembershipLog::from_stored(
            account_id,
            genesis_hash,
            stored_json,
            clock(now)?,
        ))?))
    }
    #[wasm_bindgen(js_name = storedJson)]
    pub fn stored_json(&self) -> JsResult<String> {
        err(self.0.stored_json())
    }
    pub fn snapshot(&self) -> MembershipLog {
        MembershipLog(self.0.snapshot())
    }
    #[wasm_bindgen(js_name = accountId)]
    pub fn account_id(&self) -> String {
        self.0.account_id()
    }
    #[wasm_bindgen(js_name = genesisHash)]
    pub fn genesis_hash(&self) -> String {
        self.0.genesis_hash()
    }
    pub fn head(&self) -> JsResult<JsValue> {
        to_js(&self.0.head())
    }
    pub fn entries(&self) -> Vec<String> {
        self.0.entries()
    }
    #[wasm_bindgen(js_name = entriesAfter)]
    pub fn entries_after(&self, seq: f64) -> JsResult<Vec<String>> {
        Ok(self.0.entries_after(ms(seq)?))
    }
    pub fn members(&self) -> JsResult<JsValue> {
        to_js(&self.0.members())
    }
    pub fn member(&self, device_id: String) -> JsResult<JsValue> {
        to_js(&self.0.member(device_id))
    }
    pub fn host(&self, host_id: String) -> JsResult<JsValue> {
        to_js(&self.0.host(host_id))
    }
    #[wasm_bindgen(js_name = recoveryKey)]
    pub fn recovery_key(&self) -> JsResult<JsValue> {
        to_js(&self.0.recovery_key())
    }
    #[wasm_bindgen(js_name = kBackup)]
    pub fn k_backup(&self) -> JsResult<JsValue> {
        to_js(&self.0.k_backup())
    }
    pub fn frozen(&self) -> JsResult<JsValue> {
        to_js(&self.0.frozen())
    }
    #[wasm_bindgen(js_name = pendingRecovery)]
    pub fn pending_recovery(&self, now: JsValue) -> JsResult<JsValue> {
        ok(self.0.pending_recovery(clock(now)?))
    }
    pub fn relation(&self, h: JsValue) -> JsResult<JsValue> {
        ok(self.0.relation(head(h)?))
    }
    pub fn evaluate(&self, entries: Vec<String>, now: JsValue) -> JsResult<JsValue> {
        ok(self.0.evaluate(entries, clock(now)?))
    }
    pub fn extend(&self, entries: Vec<String>, now: JsValue) -> JsResult<JsValue> {
        ok(self.0.extend(entries, clock(now)?))
    }
    pub fn advance(&self, now: JsValue) -> JsResult<JsValue> {
        ok(self.0.advance(clock(now)?))
    }
    /// Host role: the membership side of admitting `deviceId` after its
    /// carriage (commits the evaluation).
    #[cfg(feature = "host")]
    #[wasm_bindgen(js_name = admitCarrier)]
    pub fn admit_carrier(
        &self,
        device_id: String,
        entries: Vec<String>,
        more: bool,
        now: JsValue,
    ) -> JsResult<JsValue> {
        ok(self.0.admit_carrier(device_id, entries, more, clock(now)?))
    }
    #[wasm_bindgen(js_name = draftEntry)]
    pub fn draft_entry(
        &self,
        signer: String,
        signed_at: f64,
        action_json: String,
    ) -> JsResult<String> {
        err(self.0.draft_entry(signer, ms(signed_at)?, action_json))
    }
    /// How full the log is: `{entries, maxEntries, members, maxMembers,
    /// hosts, maxHosts, level, entriesLevel, membersLevel, hostsLevel}`
    /// (levels `ok`, `nearly_full`, `full`).
    pub fn capacity(&self) -> JsResult<JsValue> {
        to_js(&self.0.capacity())
    }
    /// `null` to go ahead, else `{type: "log_full" | "members_full" |
    /// "hosts_full" | "service_change_too_soon" | "groups_full" |
    /// "enc_key_reused" | "k_backup_drops_kid" |
    /// "k_backup_older_kid_first" | "k_backup_out_of_order", lastSignedAt?,
    /// retryAt?, kid?}`
    /// (advisory, for signers: `service_change_too_soon` carries
    /// `lastSignedAt` and `retryAt`; `groups_full` is a `group_set` of
    /// a new group beside 64 live ones; `enc_key_reused` a `host_enc_key` of a key already set for
    /// that host since its newest `add_host`; `k_backup_drops_kid` a
    /// `k_backup` leaving out `kid`, which the newest committed `k_backup`
    /// lists, `k_backup_older_kid_first` one whose current kid `kid` is an
    /// older listed kid: to prune kids, `checkKBackupPrune`).
    #[wasm_bindgen(js_name = checkChange)]
    pub fn check_change(&self, action_json: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.check_change(action_json, ms(now_ms)?))
    }
    /// `checkChange` for a `k_backup` that drops kids on purpose: the kids
    /// in `pruned` (trailing kids of the newest committed `k_backup` after
    /// its current one) may be left out; `{type:
    /// "k_backup_prune_not_trailing", kid}` for one that isn't such a kid,
    /// or any with another action.
    #[wasm_bindgen(js_name = checkKBackupPrune)]
    pub fn check_k_backup_prune(
        &self,
        action_json: String,
        now_ms: f64,
        pruned: Vec<String>,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .check_k_backup_prune(action_json, ms(now_ms)?, pruned))
    }
    /// `{refusal, advisories}`: `refusal` as `checkChange` gives it (then
    /// `advisories` is `[]`: the refusal stands), else `null` and
    /// `advisories` `[{type: "previous_key_window", hostId,
    /// previousEncKid, replacedAtSeq, replacedSignedAt}]` (advisory, for
    /// signers: a `host_enc_key` of a host whose previous key isn't retired
    /// and was replaced by an entry signed less than 24 h before; a second
    /// rotation cuts its window short).
    #[wasm_bindgen(js_name = changeAdvisories)]
    pub fn change_advisories(&self, action_json: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.change_advisories(action_json, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = checkMember)]
    pub fn check_member(&self, member_json: String) -> JsResult<String> {
        err(self.0.check_member(member_json))
    }
    /// `{scope: {hosts, groups?, sessions?, ops}, expiresAt}` of the
    /// active service member, or `null` (status only: an expired service is
    /// still returned; compare `expiresAt` with the time yourself).
    #[wasm_bindgen(js_name = serviceGrant)]
    pub fn service_grant(&self, device_id: String) -> JsResult<JsValue> {
        to_js(&self.0.service_grant(device_id))
    }
    /// `r9_svc` of the active service member, or `null`.
    #[wasm_bindgen(js_name = serviceKeyFingerprint)]
    pub fn service_key_fingerprint(&self, device_id: String) -> Option<String> {
        self.0.service_key_fingerprint(device_id)
    }
    /// The entry this list is held at (designs/groups.md §8): `{seq,
    /// action}`, the entry right after the head whose action this verifier
    /// doesn't know, as the last `verify` or `extend` found it; `null`
    /// when neither found one, and once the head moved.
    #[wasm_bindgen(js_name = unknownAction)]
    pub fn unknown_action(&self) -> JsResult<JsValue> {
        to_js(&self.0.unknown_action())
    }
    /// The `seq` of the host's first `add_host` after its last
    /// `remove_host`, or `null`.
    #[wasm_bindgen(js_name = hostMembershipEpoch)]
    pub fn host_membership_epoch(&self, host_id: String) -> JsResult<JsValue> {
        to_js(&self.0.host_membership_epoch(host_id))
    }
    /// The live groups, by id: `[{id, name, address, hosts, messaging,
    /// reposHash}]` (`hosts` the hosts in it now; `reposHash` `null` for
    /// a group with no repos).
    pub fn groups(&self) -> JsResult<JsValue> {
        to_js(&self.0.groups())
    }
    /// The live group `groupId`, or `null`.
    pub fn group(&self, group_id: String) -> JsResult<JsValue> {
        to_js(&self.0.group(group_id))
    }
    /// The live group with `address` (ignoring ASCII case), or `null`.
    #[wasm_bindgen(js_name = groupByAddress)]
    pub fn group_by_address(&self, address: String) -> JsResult<JsValue> {
        to_js(&self.0.group_by_address(address))
    }
    /// Whether a `group_remove` ended `groupId`.
    #[wasm_bindgen(js_name = groupRemoved)]
    pub fn group_removed(&self, group_id: String) -> bool {
        self.0.group_removed(group_id)
    }
    /// The live groups the host is in, by id.
    #[wasm_bindgen(js_name = hostGroups)]
    pub fn host_groups(&self, host_id: String) -> JsResult<JsValue> {
        to_js(&self.0.host_groups(host_id))
    }
    /// The groups under which the two hosts may message each other
    /// (live, `messaging` true, holding both; empty for one host with
    /// itself), by id.
    #[wasm_bindgen(js_name = messagingGroups)]
    pub fn messaging_groups(&self, a: String, b: String) -> JsResult<JsValue> {
        to_js(&self.0.messaging_groups(a, b))
    }
    /// Whether the two hosts may message each other.
    #[wasm_bindgen(js_name = mayMessage)]
    pub fn may_message(&self, a: String, b: String) -> bool {
        self.0.may_message(a, b)
    }
    /// An address for a group named `name` that no live group of this
    /// list has.
    #[wasm_bindgen(js_name = groupAddress)]
    pub fn group_address(&self, name: String) -> String {
        self.0.group_address(name)
    }
    /// `{current, previous}` of a host's encryption keys, each `{encKid,
    /// key, seq, hostTrustGen}` (`previous` adds `retired` and
    /// `replacedAtSeq`: `{key, retired, replacedAtSeq}`), or `null`.
    #[wasm_bindgen(js_name = hostEncKey)]
    pub fn host_enc_key(&self, host_id: String) -> JsResult<JsValue> {
        to_js(&self.0.host_enc_key(host_id))
    }
    /// A renewal's action JSON (current scope, later `expiresAt`).
    #[wasm_bindgen(js_name = serviceRenewalAction)]
    pub fn service_renewal_action(
        &self,
        device_id: String,
        expires_at: f64,
        signed_at: f64,
    ) -> JsResult<String> {
        err(self
            .0
            .service_renewal_action(device_id, ms(expires_at)?, ms(signed_at)?))
    }
    /// A narrowing's action JSON (`expiresAt` `null`: unchanged).
    #[wasm_bindgen(js_name = serviceNarrowingAction)]
    pub fn service_narrowing_action(
        &self,
        device_id: String,
        scope: JsValue,
        expires_at: Option<f64>,
        signed_at: f64,
    ) -> JsResult<String> {
        err(self.0.service_narrowing_action(
            device_id,
            service_scope(scope)?,
            expires_at.map(ms).transpose()?,
            ms(signed_at)?,
        ))
    }
}

// ------------------------------------------- service builders, groups

/// `{hosts, groups?, sessions?, ops}` (any order; `view` is added).
fn service_scope(v: JsValue) -> JsResult<crate::types::ServiceScopeInfo> {
    #[derive(Deserialize)]
    struct S {
        hosts: Vec<String>,
        #[serde(default)]
        groups: Option<Vec<String>>,
        #[serde(default)]
        sessions: Option<Vec<String>>,
        ops: Vec<String>,
    }
    let s: S = serde_wasm_bindgen::from_value(v)
        .map_err(|_| bad("scope {hosts, groups?, sessions?, ops}"))?;
    Ok(crate::types::ServiceScopeInfo {
        hosts: s.hosts,
        groups: s.groups,
        sessions: s.sessions,
        ops: s.ops,
    })
}

/// The action JSON of a service `add` (for `draftEntry`/`checkChange`).
#[wasm_bindgen(js_name = serviceAddAction)]
pub fn service_add_action(
    device_id: String,
    auth_alg: &str,
    auth_raw: Vec<u8>,
    scope: JsValue,
    expires_at: f64,
    signed_at: f64,
) -> JsResult<String> {
    err(crate::service::service_add_action(
        device_id,
        key(auth_alg, auth_raw)?,
        service_scope(scope)?,
        ms(expires_at)?,
        ms(signed_at)?,
    ))
}

/// The action JSON of a service `set_roles`.
#[wasm_bindgen(js_name = serviceSetRolesAction)]
pub fn service_set_roles_action(
    device_id: String,
    scope: JsValue,
    expires_at: f64,
    signed_at: f64,
) -> JsResult<String> {
    err(crate::service::service_set_roles_action(
        device_id,
        service_scope(scope)?,
        ms(expires_at)?,
        ms(signed_at)?,
    ))
}

/// The action JSON of a `group_set`: `group` is the group's whole
/// state `{id, name, address, hosts, messaging, reposHash?}` (`hosts` in
/// any order; `reposHash` absent, `undefined` or `null` for no repos).
#[wasm_bindgen(js_name = groupSetAction)]
pub fn group_set_action(group: JsValue, signed_at: f64) -> JsResult<String> {
    err(crate::host_actions::group_set_action(
        js_group(group)?,
        ms(signed_at)?,
    ))
}

/// A group as `groupSetAction` takes one and `MembershipLog.groups`
/// gives one.
fn js_group(group: JsValue) -> JsResult<crate::types::GroupInfo> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct P {
        id: String,
        name: String,
        address: String,
        hosts: Vec<String>,
        messaging: bool,
        #[serde(default)]
        repos_hash: Option<String>,
    }
    only_fields(
        &group,
        &["id", "name", "address", "hosts", "messaging", "reposHash"],
        "a group",
    )?;
    let p: P = serde_wasm_bindgen::from_value(group)
        .map_err(|_| bad("group {id, name, address, hosts, messaging, reposHash?}"))?;
    Ok(crate::types::GroupInfo {
        id: p.id,
        name: p.name,
        address: p.address,
        hosts: p.hosts,
        messaging: p.messaging,
        repos_hash: p.repos_hash,
    })
}

/// The groups that match a session on `hostId` whose workspace has
/// `repoKey` (`undefined`: none): `groups` as `MembershipLog.groups`
/// gives them, `documents` the accepted repos documents' bytes
/// (`Uint8Array[]`).
#[wasm_bindgen(js_name = matchingGroups)]
pub fn matching_groups(
    groups: Vec<JsValue>,
    documents: Vec<js_sys::Uint8Array>,
    host_id: String,
    repo_key: Option<String>,
) -> JsResult<JsValue> {
    ok(crate::session_group::matching_groups(
        groups.into_iter().map(js_group).collect::<JsResult<_>>()?,
        documents.iter().map(js_sys::Uint8Array::to_vec).collect(),
        host_id,
        repo_key,
    ))
}

/// The session's group among its `matches` (`matchingGroups`), its
/// launch having `named` a group's id or none; `undefined` or `null`:
/// none.
#[wasm_bindgen(js_name = sessionGroup)]
pub fn session_group(matches: Vec<JsValue>, named: Option<String>) -> JsResult<JsValue> {
    ok(crate::session_group::session_group(
        matches.into_iter().map(js_group).collect::<JsResult<_>>()?,
        named,
    ))
}

/// The action JSON of a `group_remove`.
#[wasm_bindgen(js_name = groupRemoveAction)]
pub fn group_remove_action(group_id: String, signed_at: f64) -> JsResult<String> {
    err(crate::host_actions::group_remove_action(
        group_id,
        ms(signed_at)?,
    ))
}

/// The address an app gives a group named `name` (`taken`: the
/// addresses of the list's live groups; `MembershipLog.groupAddress`
/// passes them itself).
#[wasm_bindgen(js_name = groupAddressFromName)]
pub fn group_address_from_name(name: String, taken: Vec<String>) -> String {
    crate::host_actions::group_address_from_name(name, taken)
}

/// The action JSON of a `host_enc_key` (`encAlg` `x25519`; `encSigB64u` the
/// host's own signature over the key, 64 bytes of base64url).
#[wasm_bindgen(js_name = hostEncKeyAction)]
pub fn host_enc_key_action(
    host_id: String,
    host_trust_gen: f64,
    enc_alg: &str,
    enc_raw: Vec<u8>,
    enc_sig_b64u: String,
    retire_previous: bool,
    signed_at: f64,
) -> JsResult<String> {
    err(crate::host_actions::host_enc_key_action(
        host_id,
        ms(host_trust_gen)?,
        key(enc_alg, enc_raw)?,
        enc_sig_b64u,
        retire_previous,
        ms(signed_at)?,
    ))
}

/// Whether the host's `enc_sig` over its `enc_key` verifies: `false` for
/// anything else, never a throw, as the UniFFI `verify_host_enc_sig`
/// (malformed values included: an unknown `hostAlg` or `encAlg`, and a
/// `hostTrustGen` that isn't a non-negative safe integer, which UniFFI's
/// `u64` can't carry).
#[wasm_bindgen(js_name = verifyHostEncSig)]
#[allow(clippy::too_many_arguments)]
pub fn verify_host_enc_sig(
    host_alg: &str,
    host_raw: Vec<u8>,
    account_id: String,
    genesis_hash: String,
    host_id: String,
    host_trust_gen: f64,
    enc_alg: &str,
    enc_raw: Vec<u8>,
    enc_sig_b64u: String,
) -> bool {
    let (Ok(host_key), Ok(host_trust_gen), Ok(enc_key)) = (
        key(host_alg, host_raw),
        ms(host_trust_gen),
        key(enc_alg, enc_raw),
    ) else {
        return false;
    };
    crate::host_actions::verify_host_enc_sig(
        host_key,
        account_id,
        genesis_hash,
        host_id,
        host_trust_gen,
        enc_key,
        enc_sig_b64u,
    )
}

/// `r9_svc` of a service `auth_key` (`alg` `p256` or `ed25519`, raw bytes).
#[wasm_bindgen(js_name = serviceKeyFingerprint)]
pub fn service_key_fingerprint(auth_alg: &str, auth_raw: Vec<u8>) -> JsResult<String> {
    err(crate::service::service_key_fingerprint(key(
        auth_alg, auth_raw,
    )?))
}

#[wasm_bindgen(js_name = repoKeyOfRemote)]
pub fn repo_key_of_remote(url: String) -> Option<String> {
    crate::service::repo_key_of_remote(url)
}

#[wasm_bindgen(js_name = localFolderKey)]
pub fn local_folder_key(folder_name: String) -> String {
    crate::service::local_folder_key(folder_name)
}

/// The bytes to HMAC (WebCrypto: `crypto.subtle.sign("HMAC", key, …)`).
#[wasm_bindgen(js_name = repoKeyHashInput)]
pub fn repo_key_hash_input(repo_key: String) -> Vec<u8> {
    crate::service::repo_key_hash_input(repo_key)
}

#[wasm_bindgen(js_name = repoKeyHashFromMac)]
pub fn repo_key_hash_from_mac(kid: String, mac: Vec<u8>) -> JsResult<String> {
    err(crate::service::repo_key_hash_from_mac(kid, mac))
}

#[wasm_bindgen(js_name = isRepoKeyHash)]
pub fn is_repo_key_hash(text: String) -> bool {
    crate::service::is_repo_key_hash(text)
}

/// The software form over `{kid, k}` (bots and tests: `K` in JS memory).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = repoKeyHash)]
pub fn repo_key_hash(account_key: JsValue, repo_key: String) -> JsResult<String> {
    #[derive(Deserialize)]
    struct K {
        kid: String,
        #[serde(with = "serde_bytes")]
        k: Vec<u8>,
    }
    let k: K = serde_wasm_bindgen::from_value(account_key).map_err(|_| bad("key {kid, k}"))?;
    err(crate::service::repo_key_hash(
        crate::types::AccountKey { kid: k.kid, k: k.k },
        repo_key,
    ))
}

// --------------------------------------- control records (Station builders)

/// A control record's body as JS passes it: `ControlRecordBody`'s fields
/// in camelCase, absent ones omitted, `undefined` or `null`; no other field.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsControlBody {
    account_id: String,
    genesis_hash: String,
    origin: String,
    feed_id: String,
    principal: String,
    principal_key: String,
    signer: String,
    action: String,
    #[serde(default)]
    interrupt_running: Option<bool>,
    record_id: String,
    issued_at: f64,
    integration_id: String,
    by: String,
}

/// `v` is a plain object with no key outside `fields` (serde-wasm-bindgen
/// reads only the fields a struct names, so `deny_unknown_fields` alone
/// would let a misspelled one through unread).
fn only_fields(v: &JsValue, fields: &[&str], what: &str) -> JsResult<()> {
    use wasm_bindgen::JsCast;
    let object = v
        .dyn_ref::<js_sys::Object>()
        .ok_or_else(|| bad(&format!("{what} is an object")))?;
    for key in js_sys::Object::keys(object).iter() {
        let key = key.as_string().unwrap_or_default();
        if !fields.contains(&key.as_str()) {
            return Err(bad(&format!("{what}: unknown field {key}")));
        }
    }
    Ok(())
}

fn control_body(v: JsValue) -> JsResult<ControlRecordBody> {
    only_fields(
        &v,
        &[
            "accountId",
            "genesisHash",
            "origin",
            "feedId",
            "principal",
            "principalKey",
            "signer",
            "action",
            "interruptRunning",
            "recordId",
            "issuedAt",
            "integrationId",
            "by",
        ],
        "a control record body",
    )?;
    let b: JsControlBody = serde_wasm_bindgen::from_value(v).map_err(|e| {
        bad(&format!(
            "a control record body {{accountId, genesisHash, origin, feedId, principal, principalKey, signer, action, interruptRunning?, recordId, issuedAt, integrationId, by}}: {e}"
        ))
    })?;
    Ok(ControlRecordBody {
        account_id: b.account_id,
        genesis_hash: b.genesis_hash,
        origin: b.origin,
        feed_id: b.feed_id,
        principal: b.principal,
        principal_key: b.principal_key,
        signer: b.signer,
        action: b.action,
        interrupt_running: b.interrupt_running,
        record_id: b.record_id,
        issued_at: ms(b.issued_at)?,
        integration_id: b.integration_id,
        by: b.by,
    })
}

/// The shared vocabulary of reasons, every code once in a fixed order
/// (`control_why_codes`): a well-formed reason outside it, read from a
/// `control_ack`, is a later version's, unrecognized.
#[wasm_bindgen(js_name = controlWhyCodes)]
pub fn control_why_codes() -> Vec<String> {
    crate::control::control_why_codes()
}

/// A record's body, field by field (`parse_control_record`).
#[wasm_bindgen(js_name = parseControlRecord)]
pub fn parse_control_record(record_json: String) -> JsResult<JsValue> {
    ok(crate::control::parse_control_record(record_json))
}

/// The verdict on a record against `log` (`verify_control_record`):
/// `{type: "valid", signer, keySeq, head}`, `{type: "pending", reason}` or
/// `{type: "refused", reason}`.
#[wasm_bindgen(js_name = verifyControlRecord)]
pub fn verify_control_record(log: &MembershipLog, record_json: String) -> JsResult<JsValue> {
    ok(crate::control::verify_control_record(
        log.0.clone(),
        record_json,
    ))
}

/// A current manager's re-signed copy judged against a removed or demoted
/// manager's stop (`control::check_resigned_copy`): `{originalRecordId,
/// copyRecordId, signer, principal, action, feed}` (`feed` `original` or
/// `candidate`), or throws `kind: "invalid"` with the copy check's `code`
/// and `detail`.
#[wasm_bindgen(js_name = checkResignedCopy)]
pub fn check_resigned_copy(
    log: &MembershipLog,
    original_json: String,
    copy_json: String,
    candidate_feed_id: String,
) -> JsResult<JsValue> {
    ok(crate::control::check_resigned_copy(
        log.0.clone(),
        original_json,
        copy_json,
        candidate_feed_id,
    ))
}

/// `checkResignedCopy`'s codes, in the order its checks run
/// (`control::resigned_copy_codes`).
#[wasm_bindgen(js_name = resignedCopyCodes)]
pub fn resigned_copy_codes() -> Vec<String> {
    crate::control::resigned_copy_codes()
}

/// The bytes a key signs for `body` (`control_record_signing_input`): a
/// Station's key in WebCrypto or a KMS signs them, then
/// `controlRecordWithSignature` makes the record.
#[wasm_bindgen(js_name = controlRecordSigningInput)]
pub fn control_record_signing_input(body: JsValue) -> JsResult<Vec<u8>> {
    err(crate::control::control_record_signing_input(control_body(
        body,
    )?))
}

/// The record of `body` with `signature` by the key `signerAlg`/`signerRaw`
/// (`control_record_with_signature`; verified before it is returned).
#[wasm_bindgen(js_name = controlRecordWithSignature)]
pub fn control_record_with_signature(
    body: JsValue,
    signer_alg: &str,
    signer_raw: Vec<u8>,
    signature: Vec<u8>,
) -> JsResult<String> {
    err(crate::control::control_record_with_signature(
        control_body(body)?,
        key(signer_alg, signer_raw)?,
        signature,
    ))
}

/// A record signed with a key of a software store (bots and tests; a
/// Station keeps its keys in its own key store and uses
/// `controlRecordSigningInput`).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = buildControlRecord)]
pub fn build_control_record(
    store: &SoftwareKeyStore,
    key_id: String,
    body: JsValue,
) -> JsResult<String> {
    err(crate::control::build_control_record_with(
        &*store.0,
        &key_id,
        &control_body(body)?,
    ))
}

/// The reference control state of one device list (`ControlStateHandle`).
#[wasm_bindgen]
pub struct ControlStateHandle(Arc<crate::control::ControlStateHandle>);

#[wasm_bindgen]
impl ControlStateHandle {
    #[wasm_bindgen(constructor)]
    pub fn new(log: &MembershipLog) -> ControlStateHandle {
        ControlStateHandle(crate::control::ControlStateHandle::new(log.0.clone()))
    }
    /// A state `toJson()` wrote, for `log`'s device list.
    #[wasm_bindgen(js_name = fromJson)]
    pub fn from_json(log: &MembershipLog, state_json: String) -> JsResult<ControlStateHandle> {
        Ok(ControlStateHandle(err(
            crate::control::ControlStateHandle::from_json(log.0.clone(), state_json),
        )?))
    }
    /// The durable state (canonical JSON): store the next state's after
    /// every `apply`.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> String {
        self.0.to_json()
    }
    /// Every principal the state has a part for, sorted.
    pub fn principals(&self) -> Vec<String> {
        self.0.principals()
    }
    /// `principal`'s part (canonical JSON), or `undefined`: what a store
    /// keeping one row per principal writes for each principal a
    /// transition `touched`.
    pub fn part(&self, principal: String) -> Option<String> {
        self.0.part(principal)
    }
    /// What is in force for `principal`: `{revoked, interrupted, held,
    /// coverage}` (`revoked` and `coverage`, `{origin, feedId}`, `null`
    /// when there are none).
    pub fn standing(&self, principal: String) -> JsResult<JsValue> {
        to_js(&self.0.standing(principal))
    }
    /// Applies a record to this state (`pos`: `{origin, feedId, feedSeq}`,
    /// or `null`/`undefined` for no position) and returns a
    /// `ControlTransition`: `applied` (`{result, effects: [{effect,
    /// result}], actions: [{type, principal, …}], evidence, why}`) and `next`,
    /// the state after it, and `touched`, the principals whose part it
    /// changed. This handle doesn't change: use `next` once your
    /// transaction storing `next.toJson()` (or the touched parts)
    /// committed.
    pub fn apply(
        &self,
        record_json: String,
        log: &MembershipLog,
        pos: JsValue,
    ) -> JsResult<ControlTransition> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct P {
            origin: String,
            feed_id: String,
            feed_seq: f64,
        }
        let pos = if pos.is_null() || pos.is_undefined() {
            None
        } else {
            only_fields(&pos, &["origin", "feedId", "feedSeq"], "pos")?;
            let p: P = serde_wasm_bindgen::from_value(pos)
                .map_err(|_| bad("pos {origin, feedId, feedSeq}, or null"))?;
            Some(ControlFeedPos {
                origin: p.origin,
                feed_id: p.feed_id,
                feed_seq: ms(p.feed_seq)?,
            })
        };
        let transition = err(self.0.apply(record_json, log.0.clone(), pos))?;
        Ok(ControlTransition {
            applied: to_js(&transition.applied)?,
            next: transition.next,
            touched: transition.touched,
        })
    }
}

/// The state of `log`'s device list made of the stored parts that name it
/// (`control_state_from_parts`): `parts` is an array of `{principal,
/// partJson}`, in any order. Returns a `ControlLoadedParts`: `state` (a
/// `ControlStateHandle`) and `foreign`, the principals whose parts name
/// another account or genesis, skipped: delete their rows.
#[wasm_bindgen(js_name = controlStateFromParts)]
pub fn control_state_from_parts(
    log: &MembershipLog,
    parts: JsValue,
) -> JsResult<ControlLoadedParts> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct P {
        principal: String,
        part_json: String,
    }
    let parts = items::<P>(
        &parts,
        &["principal", "partJson"],
        "parts [{principal, partJson}]",
    )?
    .into_iter()
    .map(|p| crate::types::ControlStatePart {
        principal: p.principal,
        part_json: p.part_json,
    })
    .collect();
    let loaded = err(crate::control::control_state_from_parts(
        log.0.clone(),
        parts,
    ))?;
    Ok(ControlLoadedParts {
        state: loaded.state,
        foreign: loaded.foreign,
    })
}

/// What `controlStateFromParts` gives (`crate::control::ControlLoadedParts`).
#[wasm_bindgen]
pub struct ControlLoadedParts {
    state: Arc<crate::control::ControlStateHandle>,
    foreign: Vec<String>,
}

#[wasm_bindgen]
impl ControlLoadedParts {
    /// The state of the device list, made of its own parts.
    #[wasm_bindgen(getter)]
    pub fn state(&self) -> ControlStateHandle {
        ControlStateHandle(self.state.clone())
    }
    /// The principals whose parts name another list (sorted): delete them.
    #[wasm_bindgen(getter)]
    pub fn foreign(&self) -> Vec<String> {
        self.foreign.clone()
    }
}

/// What `ControlStateHandle.apply` gives (`crate::control::ControlTransition`).
#[wasm_bindgen]
pub struct ControlTransition {
    applied: JsValue,
    next: Arc<crate::control::ControlStateHandle>,
    touched: Vec<String>,
}

#[wasm_bindgen]
impl ControlTransition {
    /// What the record did: `{result, effects, actions, evidence, why}`
    /// (`why` `null` when the record counted without question).
    #[wasm_bindgen(getter)]
    pub fn applied(&self) -> JsValue {
        self.applied.clone()
    }
    /// The state after the record: use it once the transaction storing
    /// `next.toJson()` committed (until then the handle applied on is the
    /// current state).
    #[wasm_bindgen(getter)]
    pub fn next(&self) -> ControlStateHandle {
        ControlStateHandle(self.next.clone())
    }
    /// The principals whose part `next` changed: the record's, or none.
    #[wasm_bindgen(getter)]
    pub fn touched(&self) -> Vec<String> {
        self.touched.clone()
    }
}

// ----------------------- Station calls and acknowledgments (Station builders)

/// The objects of the array `v`, each with no key outside `fields`, read
/// as `T`.
fn items<T: serde::de::DeserializeOwned>(
    v: &JsValue,
    fields: &[&str],
    what: &str,
) -> JsResult<Vec<T>> {
    use wasm_bindgen::JsCast;
    let array = v
        .dyn_ref::<js_sys::Array>()
        .ok_or_else(|| bad(&format!("{what} is an array")))?;
    array
        .iter()
        .map(|item| {
            only_fields(&item, fields, what)?;
            serde_wasm_bindgen::from_value(item).map_err(|e| bad(&format!("{what}: {e}")))
        })
        .collect()
}

/// `[{effect, result, why?}]`, by their wire names: `why` (O5) absent,
/// `null` or a reason's code.
fn effect_results(v: &JsValue) -> JsResult<Vec<crate::types::ControlEffectResult>> {
    #[derive(Deserialize)]
    struct E {
        effect: String,
        result: String,
        #[serde(default)]
        why: Option<String>,
    }
    items::<E>(
        v,
        &["effect", "result", "why"],
        "effects [{effect, result, why?}]",
    )?
    .into_iter()
    .map(|e| {
        Ok(crate::types::ControlEffectResult {
            effect: crate::station::effect_kind_of(&e.effect)
                .ok_or_else(|| bad("effect: revocation, interrupt, hold, release or cover"))?,
            result: crate::station::result_kind_of(&e.result)
                .ok_or_else(|| bad("result: applied, duplicate, pending or refused"))?,
            why: e.why,
        })
    })
    .collect()
}

fn strict_head(v: JsValue) -> JsResult<crate::types::LogHead> {
    only_fields(&v, &["seq", "hash"], "head {seq, hash}")?;
    head(v)
}

/// A host's call to its Station, read strictly (`relay_decode_to_station`):
/// `{type: "control_sync", requestId, origin, feedId?, after}`, `{type:
/// "control_ack", ack: {…}}` or `{type: "membership_fetch", after}`.
#[wasm_bindgen(js_name = relayDecodeToStation)]
pub fn relay_decode_to_station(message: String) -> JsResult<JsValue> {
    ok(crate::station::relay_decode_to_station(message))
}

/// A Station's message to a host, read strictly (`relay_decode_to_host`):
/// a page is `{type: "control_sync_result", requestId, origin, feedId,
/// after, head, stationTime, records}`.
#[wasm_bindgen(js_name = relayDecodeToHost)]
pub fn relay_decode_to_host(message: String) -> JsResult<JsValue> {
    ok(crate::station::relay_decode_to_host(message))
}

/// `control_sync{request_id, origin, feed_id?, after}`
/// (`relay_control_sync`): `requestId` is the caller's, a fresh lowercase
/// UUID v4 for every call (a timeout's retry and a new link generation's
/// call included).
#[wasm_bindgen(js_name = relayControlSync)]
pub fn relay_control_sync(
    request_id: String,
    origin: String,
    feed_id: Option<String>,
    after: f64,
) -> JsResult<String> {
    err(crate::station::relay_control_sync(
        request_id,
        origin,
        feed_id,
        ms(after)?,
    ))
}

/// `control_sync_result` (`relay_control_sync_result`): the call's
/// `requestId` and `after`; `records` is `[{feedSeq, recordJson}]`, each
/// record one the control parser accepts, strictly after `after`.
#[wasm_bindgen(js_name = relayControlSyncResult)]
#[allow(clippy::too_many_arguments)]
pub fn relay_control_sync_result(
    request_id: String,
    origin: String,
    feed_id: String,
    after: f64,
    head: f64,
    station_time: f64,
    records: JsValue,
) -> JsResult<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct R {
        feed_seq: f64,
        record_json: String,
    }
    let records = items::<R>(&records, &["feedSeq", "recordJson"], "records")?
        .into_iter()
        .map(|r| {
            Ok(crate::types::RelayFeedRecord {
                feed_seq: ms(r.feed_seq)?,
                record_json: r.record_json,
            })
        })
        .collect::<JsResult<Vec<_>>>()?;
    err(crate::station::relay_control_sync_result(
        request_id,
        origin,
        feed_id,
        ms(after)?,
        ms(head)?,
        ms(station_time)?,
        records,
    ))
}

/// Whether the result text answers the call text
/// (`relay_control_sync_answers`): `"answers"`, or the first field that
/// differs, `"request_id"`, `"origin"`, `"feed_id"` or `"after"`. The
/// caller compares the link generation, account and genesis it captured
/// with the call, and keeps one live call per generation.
#[wasm_bindgen(js_name = relayControlSyncAnswers)]
pub fn relay_control_sync_answers(call: String, result: String) -> JsResult<JsValue> {
    ok(crate::station::relay_control_sync_answers(call, result))
}

/// `heads{feeds, membership}` (`relay_heads`): `feeds` is `[{origin,
/// feedId, head, stationTime}]`, `membership` `{seq, hash}`.
#[wasm_bindgen(js_name = relayHeads)]
pub fn relay_heads(feeds: JsValue, membership: JsValue) -> JsResult<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct F {
        origin: String,
        feed_id: String,
        head: f64,
        station_time: f64,
    }
    let feeds = items::<F>(
        &feeds,
        &["origin", "feedId", "head", "stationTime"],
        "feeds",
    )?
    .into_iter()
    .map(|f| {
        Ok(crate::types::RelayFeedHead {
            origin: f.origin,
            feed_id: f.feed_id,
            head: ms(f.head)?,
            station_time: ms(f.station_time)?,
        })
    })
    .collect::<JsResult<Vec<_>>>()?;
    err(crate::station::relay_heads(feeds, strict_head(membership)?))
}

/// `control_ack` (`relay_control_ack`): `{accountId, genesisHash, hostId,
/// hostTrustGen, origin, feedId, cursor, results}`, each result
/// `{recordId, effects}`.
#[wasm_bindgen(js_name = relayControlAck)]
pub fn relay_control_ack(ack: JsValue) -> JsResult<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct A {
        account_id: String,
        genesis_hash: String,
        host_id: String,
        host_trust_gen: f64,
        origin: String,
        feed_id: String,
        cursor: f64,
        #[serde(with = "serde_wasm_bindgen::preserve")]
        results: JsValue,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct R {
        record_id: String,
        #[serde(with = "serde_wasm_bindgen::preserve")]
        effects: JsValue,
    }
    let fields = [
        "accountId",
        "genesisHash",
        "hostId",
        "hostTrustGen",
        "origin",
        "feedId",
        "cursor",
        "results",
    ];
    only_fields(&ack, &fields, "control_ack")?;
    let a: A =
        serde_wasm_bindgen::from_value(ack).map_err(|e| bad(&format!("control_ack: {e}")))?;
    let results = items::<R>(&a.results, &["recordId", "effects"], "results")?
        .into_iter()
        .map(|r| {
            Ok(crate::types::RelayAckResult {
                record_id: r.record_id,
                effects: effect_results(&r.effects)?,
            })
        })
        .collect::<JsResult<Vec<_>>>()?;
    err(crate::station::relay_control_ack(
        crate::types::ControlAckInfo {
            account_id: a.account_id,
            genesis_hash: a.genesis_hash,
            host_id: a.host_id,
            host_trust_gen: ms(a.host_trust_gen)?,
            origin: a.origin,
            feed_id: a.feed_id,
            cursor: ms(a.cursor)?,
            results,
        },
    ))
}

fn refusal_code(code: &str) -> JsResult<crate::types::RelayRefusalCode> {
    match code {
        "forbidden" => Ok(crate::types::RelayRefusalCode::Forbidden),
        _ => Err(bad("a refusal's code is \"forbidden\"")),
    }
}

/// `control_sync_refused{code}` (`relay_control_sync_refused`; `code` is
/// `"forbidden"`).
#[wasm_bindgen(js_name = relayControlSyncRefused)]
pub fn relay_control_sync_refused(code: String) -> JsResult<String> {
    err(crate::station::relay_control_sync_refused(refusal_code(
        &code,
    )?))
}

/// `membership_fetch_refused{code}` (`relay_membership_fetch_refused`).
#[wasm_bindgen(js_name = relayMembershipFetchRefused)]
pub fn relay_membership_fetch_refused(code: String) -> JsResult<String> {
    err(crate::station::relay_membership_fetch_refused(
        refusal_code(&code)?,
    ))
}

/// A route proof checked as a removed host's (`verify_removed_host_route`;
/// `designs/groups.md` §10): `{hostId, hostTrustGen, removedAtSeq}`, or
/// an `invalid` error with the route proof's code. `nonce` is the
/// challenge's 32 bytes.
#[wasm_bindgen(js_name = verifyRemovedHostRoute)]
pub fn verify_removed_host_route(
    log: &MembershipLog,
    proof_json: String,
    nonce: Vec<u8>,
    room: String,
    atem_id: String,
) -> JsResult<JsValue> {
    ok(crate::station::verify_removed_host_route(
        log.0.clone(),
        proof_json,
        nonce,
        room,
        atem_id,
    ))
}

/// `control_ack_refused{code}` (`relay_control_ack_refused`).
#[wasm_bindgen(js_name = relayControlAckRefused)]
pub fn relay_control_ack_refused(code: String) -> JsResult<String> {
    err(crate::station::relay_control_ack_refused(refusal_code(
        &code,
    )?))
}

/// `host_features{features}` (`relay_host_features`): `features` an array of
/// names (`host.senders`).
#[wasm_bindgen(js_name = relayHostFeatures)]
pub fn relay_host_features(features: Vec<String>) -> JsResult<String> {
    err(crate::station::relay_host_features(features))
}

/// A host's `host_features` read strictly (`relay_decode_host_features`):
/// the listed names this build knows.
#[wasm_bindgen(js_name = relayDecodeHostFeatures)]
pub fn relay_decode_host_features(message: String) -> JsResult<Vec<String>> {
    err(crate::station::relay_decode_host_features(message))
}

/// A Station's message to a host, read strictly with the fields `accept`
/// turns on (`relay_decode_to_host_with`): `accept` is `{mailbox,
/// nativeMailbox?}` (booleans: `mailbox` `true` on a connection whose host
/// announced `host.senders`, `nativeMailbox` `true` on one whose host
/// announced `host.native_mail`; absent is `false`). Gives `{message,
/// mailbox, nativeMailbox}`: `message` as `relayDecodeToHost` gives it, each
/// mailbox `{mailboxId, head}` beside a `heads` that announces it, else
/// `null`.
#[wasm_bindgen(js_name = relayDecodeToHostWith)]
pub fn relay_decode_to_host_with(message: String, accept: JsValue) -> JsResult<JsValue> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct A {
        mailbox: bool,
        #[serde(default)]
        native_mailbox: bool,
    }
    only_fields(
        &accept,
        &["mailbox", "nativeMailbox"],
        "accept {mailbox, nativeMailbox?}",
    )?;
    let a: A = serde_wasm_bindgen::from_value(accept)
        .map_err(|_| bad("accept {mailbox, nativeMailbox?}"))?;
    ok(crate::station::relay_decode_to_host_with(
        message,
        crate::types::RelayAccept {
            mailbox: a.mailbox,
            native_mailbox: a.native_mailbox,
        },
    ))
}

/// A host's mailbox call, read strictly
/// (`relay_mailbox_decode_to_station`): `{type: "mailbox_put", requestId,
/// objectJson, objectHash, body}` (`objectJson` the object's exact text as
/// received; `body` `{kind: "atem_envelope" | "atem_result", accountId,
/// genesisHash, sender: {hostId, hostTrustGen}, recipient, encKid, id,
/// createdAt, expiresAt, signedAtHead: {seq, hash}, sealedHash}`), `{type:
/// "native_mailbox_put", requestId, objectJson, objectHash, body}` (a
/// native member's object; `body` `{accountId, genesisHash, deviceId,
/// recipient, encKid, id, createdAt, expiresAt, signedAtHead, sealedHash}`),
/// `{type: "mailbox_sync", requestId, mailboxId, after}` or `{type:
/// "mailbox_done", requestId, mailboxId, position}`.
#[wasm_bindgen(js_name = relayMailboxDecodeToStation)]
pub fn relay_mailbox_decode_to_station(message: String) -> JsResult<JsValue> {
    ok(crate::mailbox::relay_mailbox_decode_to_station(message))
}

/// A Station's mailbox message to a host, read strictly
/// (`relay_mailbox_decode_to_host`): `{type: "mailbox_stored", requestId,
/// id}`, `{type: "mailbox_put_refused", requestId, id, code: "quota" |
/// "id_reused" | "expired" | "forbidden"}`, `{type: "mailbox_sync_result",
/// requestId, mailboxId, after, head, through, objects: [{position,
/// objectJson}]}`, `{type: "mailbox_done_result", requestId, mailboxId,
/// position}`, `{type: "mailbox_sync_refused", code: "forbidden",
/// mailboxId}` or `{type: "mailbox_done_refused", code: "forbidden",
/// mailboxId}` (`mailboxId` the refused call's mailbox when the Station
/// echoes it, else `null`).
#[wasm_bindgen(js_name = relayMailboxDecodeToHost)]
pub fn relay_mailbox_decode_to_host(message: String) -> JsResult<JsValue> {
    ok(crate::mailbox::relay_mailbox_decode_to_host(message))
}

/// Whether the Station's answer text answers the host's mailbox call text
/// (`relay_mailbox_answers`): `"answers"`, or the first echoed field that
/// differs, `"request_id"`, `"id"`, `"mailbox_id"`, `"after"` or
/// `"position"`. An answer of another call's kind, or a refusal, throws
/// `wrong_message`.
#[wasm_bindgen(js_name = relayMailboxAnswers)]
pub fn relay_mailbox_answers(call: String, answer: String) -> JsResult<JsValue> {
    ok(crate::mailbox::relay_mailbox_answers(call, answer))
}

/// A mailbox object's `object_hash`, lowercase hex
/// (`mailbox_object_hash`): a host's object or a native's.
#[wasm_bindgen(js_name = mailboxObjectHash)]
pub fn mailbox_object_hash(object_json: String) -> JsResult<String> {
    err(crate::mailbox::mailbox_object_hash(object_json))
}

/// `mailbox_put{request_id, object}` (`relay_mailbox_put`): the frame of a
/// put of `objectJson` (a host's object, or a native's for a host's native
/// mailbox), with a fresh `requestId`.
#[wasm_bindgen(js_name = relayMailboxPut)]
pub fn relay_mailbox_put(request_id: String, object_json: String) -> JsResult<String> {
    err(crate::mailbox::relay_mailbox_put(request_id, object_json))
}

// ----------------------------------------------------- a native's mail

/// Whether `hostId` can take offline tasks from this list
/// (`native_mail_recipient`): `{type: "recipient", host: {hostId,
/// hostTrustGen}, encKid}` or `{type: "no_recipient", reason}`.
#[wasm_bindgen(js_name = nativeMailRecipient)]
pub fn native_mail_recipient(log: &MembershipLog, host_id: String) -> JsResult<JsValue> {
    to_js(&crate::native_mail::recipient_of(&log.0, &host_id))
}

/// Whether `deviceId` may send native mail as this list stands
/// (`native_mail_standing`): `undefined` when it may, else the reason.
#[wasm_bindgen(js_name = nativeMailStanding)]
pub fn native_mail_standing(
    log: &MembershipLog,
    device_id: String,
    signed_seq: f64,
) -> JsResult<Option<String>> {
    Ok(crate::native_mail::standing_of(
        &log.0,
        &device_id,
        ms(signed_seq)?,
    ))
}

/// `{deviceId, hostId, createdAt, expiresAt}` (the object's id is minted
/// by the core).
#[cfg(feature = "software-keys")]
fn native_mail(v: JsValue) -> JsResult<crate::native_mail::NativeMailData> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct M {
        device_id: String,
        host_id: String,
        created_at: f64,
        expires_at: f64,
    }
    const WHAT: &str = "mail {deviceId, hostId, createdAt, expiresAt}";
    only_fields(&v, &["deviceId", "hostId", "createdAt", "expiresAt"], WHAT)?;
    let m: M = serde_wasm_bindgen::from_value(v).map_err(|_| bad(WHAT))?;
    Ok(crate::native_mail::NativeMailData {
        device_id: m.device_id,
        host_id: m.host_id,
        created_at: ms(m.created_at)?,
        expires_at: ms(m.expires_at)?,
    })
}

/// `{type: "cancel", taskId}` or `{type: "interrupt", taskId,
/// rollbackTaskId?}`.
#[cfg(feature = "software-keys")]
fn native_stop(v: JsValue) -> JsResult<crate::native_mail::NativeStopData> {
    use crate::native_mail::NativeStopData;
    #[derive(Deserialize)]
    #[serde(
        tag = "type",
        rename_all = "snake_case",
        rename_all_fields = "camelCase",
        deny_unknown_fields
    )]
    enum S {
        Cancel {
            task_id: String,
        },
        Interrupt {
            task_id: String,
            rollback_task_id: Option<String>,
        },
    }
    let s: S = serde_wasm_bindgen::from_value(v)
        .map_err(|_| bad("stop {type: cancel | interrupt, taskId, rollbackTaskId?}"))?;
    Ok(match s {
        S::Cancel { task_id } => NativeStopData::Cancel { task_id },
        S::Interrupt {
            task_id,
            rollback_task_id,
        } => NativeStopData::Interrupt {
            task_id,
            rollback_task_id,
        },
    })
}

/// A task to `mail.hostId`, sealed and signed with the store's
/// `authKeyId` (`native_mail_seal_task`; a native's key is never a
/// software key: tests only): `{id, objectJson}`.
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = nativeMailSealTask)]
pub fn native_mail_seal_task(
    store: &SoftwareKeyStore,
    auth_key_id: String,
    log: &MembershipLog,
    mail: JsValue,
    task_json: String,
) -> JsResult<JsValue> {
    ok(crate::native_mail::seal_task_with(
        &*store.0,
        &auth_key_id,
        &log.0,
        &native_mail(mail)?,
        &task_json,
    ))
}

/// A stop of a task this phone sent (`native_mail_seal_stop`): `{id,
/// objectJson}`.
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = nativeMailSealStop)]
pub fn native_mail_seal_stop(
    store: &SoftwareKeyStore,
    auth_key_id: String,
    log: &MembershipLog,
    mail: JsValue,
    stop: JsValue,
) -> JsResult<JsValue> {
    ok(crate::native_mail::seal_stop_with(
        &*store.0,
        &auth_key_id,
        &log.0,
        &native_mail(mail)?,
        &native_stop(stop)?,
    ))
}

/// `membership_fetch{after}` (`relay_membership_fetch`).
#[wasm_bindgen(js_name = relayMembershipFetch)]
pub fn relay_membership_fetch(after: f64) -> JsResult<String> {
    err(crate::station::relay_membership_fetch(ms(after)?))
}

/// `membership_fetch_result{head, entries}`
/// (`relay_membership_fetch_result`): `head` `{seq, hash}`, `entries` the
/// signed objects' JSON.
#[wasm_bindgen(js_name = relayMembershipFetchResult)]
pub fn relay_membership_fetch_result(head: JsValue, entries: Vec<String>) -> JsResult<String> {
    err(crate::station::relay_membership_fetch_result(
        strict_head(head)?,
        entries,
    ))
}

/// The class of the Portal's HTTP status for a report: `"confirm"`,
/// `"retry"`, `"refuse"` or `"stop_reporting"` (`report_answer`).
#[wasm_bindgen(js_name = reportAnswer)]
pub fn report_answer(status: f64) -> JsResult<JsValue> {
    if !(status.is_finite() && status.fract() == 0.0 && (0.0..=65535.0).contains(&status)) {
        return Err(bad("an HTTP status is an integer from 0 to 65535"));
    }
    to_js(&crate::station::report_answer(status as u16))
}

/// The Station's reference acknowledgment ledger (`AckLedgerHandle`).
#[wasm_bindgen]
pub struct AckLedgerHandle(Arc<crate::station::AckLedgerHandle>);

fn ack_transition(t: crate::station::AckTransition) -> JsResult<AckTransition> {
    Ok(AckTransition {
        made: to_js(&t.made)?,
        alerts: to_js(&t.alerts)?,
        next: t.next,
    })
}

#[wasm_bindgen]
impl AckLedgerHandle {
    /// The empty ledger of the device list `accountId`/`genesisHash` at
    /// the Station `origin`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        origin: String,
        account_id: String,
        genesis_hash: String,
    ) -> JsResult<AckLedgerHandle> {
        Ok(AckLedgerHandle(err(crate::station::AckLedgerHandle::new(
            origin,
            account_id,
            genesis_hash,
        ))?))
    }
    /// A state `toJson()` wrote.
    #[wasm_bindgen(js_name = fromJson)]
    pub fn from_json(state_json: String) -> JsResult<AckLedgerHandle> {
        Ok(AckLedgerHandle(err(
            crate::station::AckLedgerHandle::from_json(state_json),
        )?))
    }
    /// The durable state (canonical JSON): store the next state's after
    /// every call that returns a transition.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> String {
        self.0.to_json()
    }
    pub fn origin(&self) -> String {
        self.0.origin()
    }
    #[wasm_bindgen(js_name = accountId)]
    pub fn account_id(&self) -> String {
        self.0.account_id()
    }
    #[wasm_bindgen(js_name = genesisHash)]
    pub fn genesis_hash(&self) -> String {
        self.0.genesis_hash()
    }
    /// A record the Station stored in its feed (`record`): for its own
    /// `revoke`, the revocation starts at `min(revokedAtMs, the record's
    /// issued_at + 1 hour)`, or at its issued_at when `revokedAtMs` is
    /// `undefined` (no authenticated original time).
    pub fn record(
        &self,
        record_json: String,
        revoked_at_ms: Option<f64>,
        covered_hosts: Vec<String>,
        now_ms: f64,
    ) -> JsResult<AckTransition> {
        ack_transition(err(self.0.record(
            record_json,
            revoked_at_ms.map(ms).transpose()?,
            covered_hosts,
            ms(now_ms)?,
        ))?)
    }
    /// An authenticated original revocation time of `principal` learned
    /// after its own revoke was recorded (`learn_revoked_at`): it only
    /// lowers the start; after the final it makes no report and changes no
    /// report or the final.
    #[wasm_bindgen(js_name = learnRevokedAt)]
    pub fn learn_revoked_at(
        &self,
        principal: String,
        revoked_at_ms: f64,
        now_ms: f64,
    ) -> JsResult<AckTransition> {
        ack_transition(err(self.0.learn_revoked_at(
            principal,
            ms(revoked_at_ms)?,
            ms(now_ms)?,
        ))?)
    }
    /// A host's `control_ack` on the link `link` (`{accountId, genesisHash,
    /// hostId, hostTrustGen, connectionId}`, the link's verified
    /// association), at `nowMs` (`ack`).
    pub fn ack(&self, link: JsValue, ack_json: String, now_ms: f64) -> JsResult<AckTransition> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct L {
            account_id: String,
            genesis_hash: String,
            host_id: String,
            host_trust_gen: f64,
            connection_id: String,
        }
        only_fields(
            &link,
            &[
                "accountId",
                "genesisHash",
                "hostId",
                "hostTrustGen",
                "connectionId",
            ],
            "link",
        )?;
        let l: L = serde_wasm_bindgen::from_value(link).map_err(|e| {
            bad(&format!(
                "link {{accountId, genesisHash, hostId, hostTrustGen, connectionId}}: {e}"
            ))
        })?;
        let link = crate::types::LinkAssociationInfo {
            account_id: l.account_id,
            genesis_hash: l.genesis_hash,
            host_id: l.host_id,
            host_trust_gen: ms(l.host_trust_gen)?,
            connection_id: l.connection_id,
        };
        ack_transition(err(self.0.ack(link, ack_json, ms(now_ms)?))?)
    }
    /// The Station's timer (`tick`).
    pub fn tick(&self, now_ms: f64) -> JsResult<AckTransition> {
        ack_transition(self.0.tick(ms(now_ms)?))
    }
    /// The Portal answered `200` (`confirm`).
    pub fn confirm(&self, report_id: String) -> JsResult<AckTransition> {
        ack_transition(self.0.confirm(report_id))
    }
    /// The Portal refused the report for good (`refuse`).
    pub fn refuse(&self, report_id: String) -> JsResult<AckTransition> {
        ack_transition(self.0.refuse(report_id))
    }
    /// The Portal answered `403` to the report client `clientId`
    /// (`stop_reporting`): every report held until a resume.
    #[wasm_bindgen(js_name = stopReporting)]
    pub fn stop_reporting(&self, client_id: String) -> JsResult<AckTransition> {
        ack_transition(err(self.0.stop_reporting(client_id))?)
    }
    /// The Station reports again as the report client `clientId`
    /// (`resume_reporting`): the stop's own ID keeps every report, another
    /// drops the reports pending then.
    #[wasm_bindgen(js_name = resumeReporting)]
    pub fn resume_reporting(&self, client_id: String) -> JsResult<AckTransition> {
        ack_transition(err(self.0.resume_reporting(client_id))?)
    }
    /// The report client ID reporting is stopped under, or `undefined`.
    #[wasm_bindgen(js_name = stoppedClientId)]
    pub fn stopped_client_id(&self) -> Option<String> {
        self.0.stopped_client_id()
    }
    /// What to send now, in order: `[{reportId, report: {type, …},
    /// notBefore}]`. For each principal only its earliest report not yet
    /// settled (confirmed, refused or dropped), when every report its
    /// `notBefore` names is settled too: the reports of one principal go in
    /// the order they were made, one at a time. Nothing while reporting is
    /// stopped.
    #[wasm_bindgen(js_name = pendingReports)]
    pub fn pending_reports(&self) -> JsResult<JsValue> {
        to_js(&self.0.pending_reports())
    }
    /// The native-signed records still to re-sign (`record_id`s, sorted).
    #[wasm_bindgen(js_name = resignAlerts)]
    pub fn resign_alerts(&self) -> Vec<String> {
        self.0.resign_alerts()
    }
    /// The reports refused for good.
    #[wasm_bindgen(js_name = refusedReports)]
    pub fn refused_reports(&self) -> Vec<String> {
        self.0.refused_reports()
    }
    /// The reports a resume under another report client ID dropped.
    #[wasm_bindgen(js_name = droppedReports)]
    pub fn dropped_reports(&self) -> Vec<String> {
        self.0.dropped_reports()
    }
    /// The report client ID each of `droppedReports()` was dropped under,
    /// in the same order.
    #[wasm_bindgen(js_name = droppedClientIds)]
    pub fn dropped_client_ids(&self) -> Vec<String> {
        self.0.dropped_client_ids()
    }
    /// The Portal refused this Station's reports (`403`).
    #[wasm_bindgen(js_name = reportingStopped)]
    pub fn reporting_stopped(&self) -> bool {
        self.0.reporting_stopped()
    }
}

/// What a ledger call gives (`crate::station::AckTransition`).
#[wasm_bindgen]
pub struct AckTransition {
    made: JsValue,
    alerts: JsValue,
    next: Arc<crate::station::AckLedgerHandle>,
}

#[wasm_bindgen]
impl AckTransition {
    /// What the call made: `[{reportId, report, notBefore}]`. Never send
    /// these: send `next.pendingReports()` once the state committed.
    #[wasm_bindgen(getter)]
    pub fn made(&self) -> JsValue {
        self.made.clone()
    }
    /// The operator alerts it raised: `{type: "report_refused", reportId}`,
    /// `{type: "reporting_stopped", clientId}` or `{type:
    /// "reports_dropped", clientId, dropped}`.
    #[wasm_bindgen(getter)]
    pub fn alerts(&self) -> JsValue {
        self.alerts.clone()
    }
    /// The state after the call: use it once the transaction storing
    /// `next.toJson()` committed.
    #[wasm_bindgen(getter)]
    pub fn next(&self) -> AckLedgerHandle {
        AckLedgerHandle(self.next.clone())
    }
}

/// A replacement feed's snapshot checked for **consistency** with the
/// records the restored Station retained
/// (`check_control_snapshot_consistency`): never a statement that a
/// history, a clock or an author's stops are complete. `marks` is an array
/// of `{principal, markMs}`; `covered` the principals the snapshot covers;
/// `provisioned` the services the Station provisioned at its origin and
/// hasn't handed over (`coverage_dropped`; may be empty; one the list
/// doesn't hold at the head is neither covered nor removed, so it fails
/// closed, Atem's reading for Astation's agreement: leave it out until its
/// `service_add` is in the list). Returns `{type:
/// "consistent"}` or `{type: "inconsistent", index, code, principal,
/// recordId, reason, effect}` (`null` where none).
#[wasm_bindgen(js_name = checkControlSnapshotConsistency)]
#[allow(clippy::too_many_arguments)]
pub fn check_control_snapshot_consistency(
    log: &MembershipLog,
    origin: String,
    candidate_feed_id: String,
    retained_json: Vec<String>,
    snapshot_json: Vec<String>,
    marks: JsValue,
    covered: Vec<String>,
    provisioned: Vec<String>,
) -> JsResult<JsValue> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct M {
        principal: String,
        mark_ms: f64,
    }
    let marks = items::<M>(
        &marks,
        &["principal", "markMs"],
        "marks [{principal, markMs}]",
    )?
    .into_iter()
    .map(|m| {
        Ok(crate::types::ControlSnapshotMark {
            principal: m.principal,
            mark_ms: ms(m.mark_ms)?,
        })
    })
    .collect::<JsResult<Vec<_>>>()?;
    ok(crate::station::check_control_snapshot_consistency(
        log.0.clone(),
        origin,
        candidate_feed_id,
        retained_json,
        snapshot_json,
        marks,
        covered,
        provisioned,
    ))
}

// ------------------------------------------------------- kit and backup

#[wasm_bindgen]
pub struct RecoveryKit(Arc<crate::kit::RecoveryKitHandle>);

#[wasm_bindgen]
impl RecoveryKit {
    pub fn generate(account_id: String, genesis_hash: String) -> JsResult<RecoveryKit> {
        Ok(RecoveryKit(err(crate::kit::RecoveryKitHandle::generate(
            account_id,
            genesis_hash,
        ))?))
    }
    pub fn make(r: Vec<u8>, account_id: String, genesis_hash: String) -> JsResult<RecoveryKit> {
        Ok(RecoveryKit(err(crate::kit::RecoveryKitHandle::make(
            r,
            account_id,
            genesis_hash,
        ))?))
    }
    pub fn read(
        r: Vec<u8>,
        account_id: String,
        genesis_hash: String,
        kit_tag: Vec<u8>,
    ) -> JsResult<RecoveryKit> {
        Ok(RecoveryKit(err(crate::kit::RecoveryKitHandle::read(
            r,
            account_id,
            genesis_hash,
            kit_tag,
        ))?))
    }
    #[wasm_bindgen(js_name = secretR)]
    pub fn secret_r(&self) -> Vec<u8> {
        self.0.secret_r()
    }
    #[wasm_bindgen(js_name = kitTag)]
    pub fn kit_tag(&self) -> Vec<u8> {
        self.0.kit_tag()
    }
    #[wasm_bindgen(js_name = recoveryKey)]
    pub fn recovery_key(&self) -> JsResult<JsValue> {
        to_js(&self.0.recovery_key())
    }
    #[wasm_bindgen(js_name = x25519Public)]
    pub fn x25519_public(&self) -> JsResult<Vec<u8>> {
        err(self.0.x25519_public())
    }
}

#[wasm_bindgen(js_name = parseKBackup)]
pub fn parse_k_backup(envelope_json: String) -> JsResult<JsValue> {
    ok(crate::kit::parse_k_backup(envelope_json))
}

#[wasm_bindgen(js_name = openKBackup)]
pub fn open_k_backup(envelope_json: String, kit: &RecoveryKit) -> JsResult<JsValue> {
    ok(crate::kit::open_k_backup(envelope_json, kit.0.clone()))
}

#[wasm_bindgen(js_name = hostAcceptTh2)]
pub fn host_accept_th2(init_json: String, accept_json: String) -> JsResult<String> {
    err(crate::kit::host_accept_th2(init_json, accept_json))
}

#[wasm_bindgen(js_name = verifyHostAccept)]
pub fn verify_host_accept(
    init_json: String,
    accept_json: String,
    log: &MembershipLog,
) -> JsResult<JsValue> {
    ok(crate::kit::verify_host_accept(
        init_json,
        accept_json,
        log.0.clone(),
    ))
}

#[wasm_bindgen]
pub struct RestoreSession(Arc<crate::kit::RestoreSession>);

#[wasm_bindgen]
impl RestoreSession {
    pub fn read(
        r: Vec<u8>,
        account_id: String,
        genesis_hash: String,
        kit_tag: Vec<u8>,
    ) -> JsResult<RestoreSession> {
        Ok(RestoreSession(err(crate::kit::RestoreSession::read(
            r,
            account_id,
            genesis_hash,
            kit_tag,
        ))?))
    }
    /// `hostAccepts`: an array of `{initJson, acceptJson}`.
    pub fn attempt(
        &self,
        relay_entries: Vec<String>,
        envelope_json: String,
        host_accepts: JsValue,
        now: JsValue,
    ) -> JsResult<JsValue> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Pair {
            init_json: String,
            accept_json: String,
        }
        let pairs: Vec<Pair> =
            serde_wasm_bindgen::from_value(host_accepts).map_err(|_| bad("host accepts"))?;
        let pairs = pairs
            .into_iter()
            .map(|p| crate::types::HostAcceptPair {
                init_json: p.init_json,
                accept_json: p.accept_json,
            })
            .collect();
        ok(self
            .0
            .attempt(relay_entries, envelope_json, pairs, clock(now)?))
    }
    /// After a restart with an enrollment in flight (its `preparedJson()`).
    pub fn resume(
        r: Vec<u8>,
        account_id: String,
        genesis_hash: String,
        kit_tag: Vec<u8>,
        prepared_json: String,
    ) -> JsResult<RestoreSession> {
        Ok(RestoreSession(err(crate::kit::RestoreSession::resume(
            r,
            account_id,
            genesis_hash,
            kit_tag,
            prepared_json,
        ))?))
    }
    /// The signed `recovery_add` to (re)send.
    pub fn outstanding(&self) -> JsResult<JsValue> {
        to_js(&self.0.outstanding())
    }
    pub fn log(&self) -> Option<MembershipLog> {
        self.0.log().map(MembershipLog)
    }
    #[wasm_bindgen(js_name = kStored)]
    pub fn k_stored(&self) -> bool {
        self.0.k_stored()
    }
    #[wasm_bindgen(js_name = mayRotateK)]
    pub fn may_rotate_k(&self, device_id: String) -> bool {
        self.0.may_rotate_k(device_id)
    }
    #[wasm_bindgen(js_name = waitingForHosts)]
    pub fn waiting_for_hosts(&self) -> Option<Vec<String>> {
        self.0.waiting_for_hosts()
    }
    #[wasm_bindgen(js_name = lastErrorCode)]
    pub fn last_error_code(&self) -> Option<String> {
        self.0.last_error_code()
    }
    pub fn enroll(&self, member_json: String, signed_at: f64) -> JsResult<JsValue> {
        ok(self.0.enroll(member_json, ms(signed_at)?))
    }
    #[wasm_bindgen(js_name = preparedJson)]
    pub fn prepared_json(&self) -> Option<String> {
        self.0.prepared_json()
    }
    #[wasm_bindgen(js_name = appendStored)]
    pub fn append_stored(&self, now: JsValue) -> JsResult<JsValue> {
        ok(self.0.append_stored(clock(now)?))
    }
    #[wasm_bindgen(js_name = appendConflict)]
    pub fn append_conflict(
        &self,
        h: JsValue,
        entries: Vec<String>,
        more: bool,
        now: JsValue,
    ) -> JsResult<JsValue> {
        ok(self.0.append_conflict(head(h)?, entries, more, clock(now)?))
    }
}

// --------------------------------------------------------- push, grants

#[wasm_bindgen]
pub struct PushHint(Arc<crate::push::PushHint>);

#[wasm_bindgen(js_name = verifyPushHint)]
pub fn verify_push_hint(
    hint_json: String,
    log: &MembershipLog,
    now_ms: f64,
    verifier: &str,
) -> JsResult<PushHint> {
    let verifier = match verifier {
        "client" => PushVerifier::Client,
        "relay" => PushVerifier::Relay,
        _ => return Err(bad("verifier is client or relay")),
    };
    Ok(PushHint(err(crate::push::verify_push_hint(
        hint_json,
        log.0.clone(),
        ms(now_ms)?,
        verifier,
    ))?))
}

#[wasm_bindgen]
impl PushHint {
    /// The approval an approval hint is about (a `task_status` hint names
    /// none: `task()`).
    pub fn approval(&self) -> JsResult<JsValue> {
        ok(self.0.approval())
    }
    /// The task a `task_status` hint is about (`{accountId, genesisHash,
    /// hostId, hostTrustGen, hintId}`).
    pub fn task(&self) -> JsResult<JsValue> {
        ok(self.0.task())
    }
    pub fn state(&self) -> JsResult<JsValue> {
        to_js(&self.0.state())
    }
    #[wasm_bindgen(js_name = createdAt)]
    pub fn created_at(&self) -> f64 {
        self.0.created_at() as f64
    }
    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> f64 {
        self.0.expires_at() as f64
    }
    #[wasm_bindgen(js_name = ackJson)]
    pub fn ack_json(&self) -> String {
        self.0.ack_json()
    }
    pub fn json(&self) -> String {
        self.0.json()
    }
    #[wasm_bindgen(js_name = checkSealed)]
    pub fn check_sealed(&self) -> JsResult<()> {
        err(self.0.check_sealed())
    }
    #[cfg(feature = "software-keys")]
    pub fn open(
        &self,
        store: &SoftwareKeyStore,
        enc_key_id: String,
        device_id: String,
    ) -> JsResult<JsValue> {
        ok(self.0.open_with(&*store.0, &enc_key_id, &device_id))
    }
}

#[wasm_bindgen]
pub struct PushHintBook(Arc<crate::push::PushHintBook>);

impl Default for PushHintBook {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl PushHintBook {
    #[wasm_bindgen(constructor)]
    pub fn new() -> PushHintBook {
        PushHintBook(crate::push::PushHintBook::new())
    }
    pub fn offer(&self, hint: &PushHint) -> JsResult<JsValue> {
        ok(self.0.offer(hint.0.clone()))
    }
    #[wasm_bindgen(js_name = isResolved)]
    pub fn is_resolved(&self, approval: JsValue) -> JsResult<bool> {
        err(self.0.is_resolved(approval_ref(approval)?))
    }
    /// Offers a verified `unlock_requested` hint (`verifyUnlockHint`).
    #[wasm_bindgen(js_name = offerUnlock)]
    pub fn offer_unlock(&self, hint: &UnlockHint) -> JsResult<JsValue> {
        ok(self.0.offer_unlock(hint.0.clone()))
    }
    /// Offers a verified `key_needed` hint (`verifyKeyHint`).
    #[wasm_bindgen(js_name = offerKey)]
    pub fn offer_key(&self, hint: &KeyHint) -> JsResult<JsValue> {
        ok(self.0.offer_key(hint.0.clone()))
    }
    /// Offers a verified `astation_message` hint
    /// (`verifyAstationMessageHint`).
    #[wasm_bindgen(js_name = offerAstationMessage)]
    pub fn offer_astation_message(&self, hint: &AstationMessageHint) -> JsResult<JsValue> {
        ok(self.0.offer_astation_message(hint.0.clone()))
    }
    /// Offers a verified `cred_requested` hint (`verifyCredRequestHint`).
    #[wasm_bindgen(js_name = offerCredRequest)]
    pub fn offer_cred_request(&self, hint: &CredRequestHint) -> JsResult<JsValue> {
        ok(self.0.offer_cred_request(hint.0.clone()))
    }
    /// Whether the book holds the resolved hint of `request` (`{accountId,
    /// genesisHash, hostId, hostTrustGen, requestId}`).
    #[wasm_bindgen(js_name = isCredRequestResolved)]
    pub fn is_cred_request_resolved(&self, request: JsValue) -> JsResult<bool> {
        err(self.0.is_cred_request_resolved(io_js(
            request,
            &[
                "accountId",
                "genesisHash",
                "hostId",
                "hostTrustGen",
                "requestId",
            ],
            "request",
        )?))
    }
    /// Whether the book holds the resolved hint of `need` (`{accountId,
    /// genesisHash, hostId, hostTrustGen, needId}`).
    #[wasm_bindgen(js_name = isKeyResolved)]
    pub fn is_key_resolved(&self, need: JsValue) -> JsResult<bool> {
        err(self.0.is_key_resolved(io_js(
            need,
            &[
                "accountId",
                "genesisHash",
                "hostId",
                "hostTrustGen",
                "needId",
            ],
            "need",
        )?))
    }
    /// Whether the book holds the resolved hint of `unlock` (`{accountId,
    /// genesisHash, hostId, hostTrustGen, unlockId}`).
    #[wasm_bindgen(js_name = isUnlockResolved)]
    pub fn is_unlock_resolved(&self, unlock: JsValue) -> JsResult<bool> {
        err(self.0.is_unlock_resolved(io_js(
            unlock,
            &[
                "accountId",
                "genesisHash",
                "hostId",
                "hostTrustGen",
                "unlockId",
            ],
            "unlock",
        )?))
    }
    pub fn prune(&self, now_ms: f64) -> JsResult<()> {
        self.0.prune(ms(now_ms)?);
        Ok(())
    }
}

#[wasm_bindgen(js_name = pushStages)]
pub fn push_stages(created_at: f64, r: JsValue) -> JsResult<JsValue> {
    to_js(&crate::push::push_stages(ms(created_at)?, recipient(r)?))
}

#[wasm_bindgen(js_name = pushSendNow)]
pub fn push_send_now(
    stage_name: &str,
    due: f64,
    now: f64,
    expires_at: f64,
    resolved: bool,
    seen: bool,
) -> JsResult<bool> {
    Ok(crate::push::push_send_now(
        stage(stage_name)?,
        ms(due)?,
        ms(now)?,
        ms(expires_at)?,
        resolved,
        seen,
    ))
}

#[wasm_bindgen(js_name = pushGuard)]
pub fn push_guard(expires_at: f64) -> JsResult<f64> {
    Ok(crate::push::push_guard(ms(expires_at)?) as f64)
}

#[wasm_bindgen(js_name = pushNextDue)]
pub fn push_next_due(
    created_at: f64,
    expires_at: f64,
    r: JsValue,
    sent: Vec<String>,
    now: f64,
) -> JsResult<Option<f64>> {
    let sent = sent
        .iter()
        .map(|s| stage(s))
        .collect::<JsResult<Vec<_>>>()?;
    Ok(crate::push::push_next_due(
        ms(created_at)?,
        ms(expires_at)?,
        recipient(r)?,
        sent,
        ms(now)?,
    )
    .map(|v| v as f64))
}

#[wasm_bindgen(js_name = verifySeen)]
pub fn verify_seen(seen_json: String, log: &MembershipLog) -> JsResult<JsValue> {
    ok(crate::push::verify_seen(seen_json, log.0.clone()))
}

#[wasm_bindgen(js_name = seenInWindow)]
pub fn seen_in_window(
    seen_json: String,
    log: &MembershipLog,
    open_created_at: f64,
) -> JsResult<bool> {
    err(crate::push::seen_in_window(
        seen_json,
        log.0.clone(),
        ms(open_created_at)?,
    ))
}

#[wasm_bindgen(js_name = seenAckJson)]
pub fn seen_ack_json(seen_json: String, log: &MembershipLog) -> JsResult<String> {
    err(crate::push::seen_ack_json(seen_json, log.0.clone()))
}

#[wasm_bindgen(js_name = pushAckMessage)]
pub fn push_ack_message(acks: Vec<String>) -> JsResult<String> {
    err(crate::push::push_ack_message(acks))
}

#[wasm_bindgen(js_name = parsePushAck)]
pub fn parse_push_ack(message_json: String) -> JsResult<Vec<String>> {
    err(crate::push::parse_push_ack(message_json))
}

#[wasm_bindgen(js_name = parseBrowserGrant)]
pub fn parse_browser_grant(grant_json: String) -> JsResult<JsValue> {
    ok(crate::push::parse_browser_grant(grant_json))
}

// ---------------------------------------------------------- connection

#[wasm_bindgen]
pub struct ClientConnection(Arc<crate::connection::ClientConnection>);

#[wasm_bindgen]
impl ClientConnection {
    /// `kind`: `native`, `service` or `browser`; a browser passes its
    /// grant (JSON) and the id of its WebCrypto key.
    #[wasm_bindgen(constructor)]
    pub fn new(
        host_id: String,
        kind: &str,
        device_id: Option<String>,
        key_id: String,
        grant_json: Option<String>,
        need_before: Option<f64>,
    ) -> JsResult<ClientConnection> {
        let kind = match kind {
            "native" => PrincipalKind::Native,
            "service" => PrincipalKind::Service,
            "browser" => PrincipalKind::Browser,
            _ => return Err(bad("kind is native, service or browser")),
        };
        let identity = ClientIdentity {
            kind,
            device_id,
            key_id,
            grant_json,
        };
        let need_before = need_before.map(ms).transpose()?;
        Ok(ClientConnection(err(
            crate::connection::ClientConnection::new(host_id, identity, need_before),
        )?))
    }
    pub fn state(&self) -> JsResult<JsValue> {
        to_js(&self.0.state())
    }
    pub fn start(&self, log: &MembershipLog, now_ms: f64) -> JsResult<Vec<u8>> {
        err(self.0.start(log.0.clone(), ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = onAcceptDeferred)]
    pub fn on_accept_deferred(
        &self,
        frame: Vec<u8>,
        log: &MembershipLog,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.on_accept_deferred(frame, log.0.clone(), ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = finishWithSignature)]
    /// The WebCrypto signature (`r‖s`) over the request's `input`; it must
    /// verify with the identity's own key (the grant's `browser_key`).
    pub fn finish_with_signature(&self, signature: Vec<u8>, now_ms: f64) -> JsResult<Vec<u8>> {
        err(self.0.finish_with_signature(signature, ms(now_ms)?))
    }
    #[cfg(feature = "software-keys")]
    #[wasm_bindgen(js_name = onAccept)]
    pub fn on_accept(
        &self,
        frame: Vec<u8>,
        log: &MembershipLog,
        store: &SoftwareKeyStore,
        now_ms: f64,
    ) -> JsResult<Vec<u8>> {
        err(self
            .0
            .on_accept_with(&frame, &log.0, &*store.0, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = onWelcome)]
    pub fn on_welcome(
        &self,
        frame: Vec<u8>,
        log: &MembershipLog,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.on_welcome(frame, log.0.clone(), ms(now_ms)?))
    }
    pub fn welcome(&self) -> JsResult<JsValue> {
        to_js(&self.0.welcome())
    }
    pub fn head(&self) -> JsResult<JsValue> {
        to_js(&self.0.head())
    }
    #[wasm_bindgen(js_name = pendingRecovery)]
    pub fn pending_recovery(&self) -> JsResult<JsValue> {
        to_js(&self.0.pending_recovery())
    }
    #[wasm_bindgen(js_name = fetchTo)]
    pub fn fetch_to(&self, log: &MembershipLog) -> JsResult<JsValue> {
        to_js(&self.0.fetch_to(log.0.clone()))
    }
    #[wasm_bindgen(js_name = isClosed)]
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    pub fn disconnect(&self) {
        self.0.disconnect()
    }
    #[wasm_bindgen(js_name = onFrame)]
    pub fn on_frame(&self, frame: Vec<u8>, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.on_frame(frame, ms(now_ms)?))
    }
    pub fn sessions(&self) -> JsResult<JsValue> {
        to_js(&self.0.sessions())
    }
    pub fn lease(&self, session_id: String, now_ms: f64) -> JsResult<JsValue> {
        to_js(&self.0.lease(session_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = bindingJson)]
    pub fn binding_json(
        &self,
        session_id: String,
        mutation: bool,
        now_ms: f64,
    ) -> JsResult<Option<String>> {
        Ok(self.0.binding_json(session_id, mutation, ms(now_ms)?))
    }
    pub fn list(&self, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.list(ms(now_ms)?))
    }
    pub fn acquire(&self, session_id: String, takeover: bool, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.acquire(session_id, takeover, ms(now_ms)?))
    }
    pub fn renew(&self, session_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.renew(session_id, ms(now_ms)?))
    }
    pub fn release(&self, session_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.release(session_id, ms(now_ms)?))
    }
    /// The two optional arguments are last: `deliver` (`"queue"`), then
    /// `files` (the ids of uploaded files, an array of strings). A text that is
    /// a `!` command goes from a service or a browser grant with all five ops
    /// only; a device's goes with `submitChatCommand`.
    #[wasm_bindgen(js_name = submitPrompt)]
    pub fn submit_prompt(
        &self,
        session_id: String,
        request_id: String,
        text: String,
        now_ms: f64,
        deliver: Option<String>,
        files: Option<Vec<String>>,
    ) -> JsResult<JsValue> {
        // `"queue"`, or `undefined`/`null` for today's prompt.
        let deliver = match deliver.as_deref() {
            None => None,
            Some("queue") => Some(Deliver::Queue),
            Some(_) => return Err(bad("unknown deliver mode")),
        };
        let files = files.unwrap_or_default();
        ok(self
            .0
            .submit_prompt(session_id, request_id, text, files, deliver, ms(now_ms)?))
    }
    /// `file` `{fileId, name, size, digest, mediaType}`; its answer is the
    /// `session` event `file_state`.
    #[wasm_bindgen(js_name = sendFileOpen)]
    pub fn send_file_open(
        &self,
        session_id: String,
        file: JsValue,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_file_open(session_id, chat_file(file)?, ms(now_ms)?))
    }
    /// The next `piece` (a `Uint8Array`) of a file, from the byte `offset`.
    #[wasm_bindgen(js_name = sendFilePut)]
    pub fn send_file_put(
        &self,
        session_id: String,
        file_id: String,
        offset: f64,
        piece: Vec<u8>,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        let offset = count(offset, "a piece's offset")?;
        ok(self
            .0
            .send_file_put(session_id, file_id, offset, piece, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = sendFileDrop)]
    pub fn send_file_drop(
        &self,
        session_id: String,
        file_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.send_file_drop(session_id, file_id, ms(now_ms)?))
    }
    /// The piece of a message's file from the byte `offset`, for an own
    /// device; its answer is the `session` event `file_data`.
    #[wasm_bindgen(js_name = sendFileGet)]
    pub fn send_file_get(
        &self,
        session_id: String,
        file_id: String,
        offset: f64,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        let offset = count(offset, "a piece's offset")?;
        ok(self
            .0
            .send_file_get(session_id, file_id, offset, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = submitInterrupt)]
    pub fn submit_interrupt(
        &self,
        session_id: String,
        request_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.submit_interrupt(session_id, request_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = submitModel)]
    pub fn submit_model(
        &self,
        session_id: String,
        request_id: String,
        model: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .submit_model(session_id, request_id, model, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = submitStop)]
    pub fn submit_stop(
        &self,
        session_id: String,
        request_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.submit_stop(session_id, request_id, ms(now_ms)?))
    }
    /// `decision`: `allow_once`, `allow_always` (with `ruleId`), `deny` (`message`
    /// may be there) or `answer` (with `answers`, an array of
    /// `{options, text}`, `options` numbers from 0, one for each question).
    #[wasm_bindgen(js_name = submitApproval)]
    #[allow(clippy::too_many_arguments)]
    pub fn submit_approval(
        &self,
        session_id: String,
        request_id: String,
        approval_id: String,
        decision: &str,
        rule_id: Option<String>,
        message: Option<String>,
        answers: JsValue,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        let answers = serde_wasm_bindgen::from_value(answers)
            .map_err(|_| bad("answers [{options, text}]"))?;
        let decision = match decision {
            "allow_once" => ApprovalChoice::AllowOnce,
            "allow_always" => ApprovalChoice::AllowAlways,
            "deny" => ApprovalChoice::Deny,
            "answer" => ApprovalChoice::Answer,
            _ => return Err(bad("decision is allow_once, allow_always, deny or answer")),
        };
        ok(self.0.submit_approval(
            session_id,
            request_id,
            approval_id,
            decision,
            rule_id,
            message,
            answers,
            ms(now_ms)?,
        ))
    }
    #[wasm_bindgen(js_name = submitRuleRevoke)]
    pub fn submit_rule_revoke(
        &self,
        session_id: String,
        request_id: String,
        rule_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .submit_rule_revoke(session_id, request_id, rule_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = receiptQuery)]
    pub fn receipt_query(
        &self,
        session_id: String,
        request_ids: Vec<String>,
        now_ms: f64,
        process_gen: Option<String>,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .receipt_query(session_id, request_ids, ms(now_ms)?, process_gen))
    }
    #[wasm_bindgen(js_name = approvalSeen)]
    pub fn approval_seen(
        &self,
        session_id: String,
        approval_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.approval_seen(session_id, approval_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = revokeGrant)]
    pub fn revoke_grant(&self, grant_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.revoke_grant(grant_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = sendHostEncKeyNew)]
    pub fn send_host_enc_key_new(&self, request_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_host_enc_key_new(request_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = sendMembership)]
    pub fn send_membership(&self, entries: Vec<String>, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_membership(entries, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = terminalSubscribe)]
    pub fn terminal_subscribe(&self, session_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.terminal_subscribe(session_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = chatOpen)]
    pub fn chat_open(
        &self,
        session_id: String,
        conversation_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.chat_open(session_id, conversation_id, ms(now_ms)?))
    }
    #[wasm_bindgen(js_name = sendJson)]
    pub fn send_json(&self, message_json: String, now_ms: f64) -> JsResult<Vec<u8>> {
        err(self.0.send_json(message_json, ms(now_ms)?))
    }
    /// `unlock_get` with what the custodian opened from its hint
    /// (`{requestHash}`, `UnlockHint.open`): `{id, frame}`; only to a host
    /// listing `host.unlock`.
    #[wasm_bindgen(js_name = sendUnlockGet)]
    pub fn send_unlock_get(
        &self,
        unlock_id: String,
        hinted: JsValue,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_unlock_get(unlock_id, unlock_plain(hinted)?, ms(now_ms)?))
    }
    /// `unlock_answer` with `{type: "grant", grant}` or `{type: "denied",
    /// denied}`: `{id, frame}`; only to a host listing `host.unlock`.
    #[wasm_bindgen(js_name = sendUnlockAnswer)]
    pub fn send_unlock_answer(
        &self,
        unlock_id: String,
        body: JsValue,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_unlock_answer(unlock_id, answer_body(body)?, ms(now_ms)?))
    }
    /// `key_get` (K rotation v2): `{id, frame}`; only to a host listing
    /// `host.keys`.
    #[wasm_bindgen(js_name = sendKeyGet)]
    pub fn send_key_get(&self, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_key_get(ms(now_ms)?))
    }
    /// `key_put` with `state` (`{statement, signature}` or `undefined`) and
    /// `grants` (`[{statement, signature, encappedKey, ciphertext}]`): `{id,
    /// frame}`; only to a host listing `host.keys`.
    #[wasm_bindgen(js_name = sendKeyPut)]
    pub fn send_key_put(&self, state: JsValue, grants: JsValue, now_ms: f64) -> JsResult<JsValue> {
        ok(self
            .0
            .send_key_put(key_state_opt(state)?, key_grants(grants)?, ms(now_ms)?))
    }
    /// `cred_requests`: `{id, frame}`; only to a host listing `host.creds`,
    /// as the three below.
    #[wasm_bindgen(js_name = sendCredRequests)]
    pub fn send_cred_requests(&self, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_cred_requests(ms(now_ms)?))
    }
    /// `cred_answer`, `answer` `"session"`, `"repo"`, `"group"`,
    /// `"host"`, `"global"` or `"denied"`: `{id, frame}`.
    #[wasm_bindgen(js_name = sendCredAnswer)]
    pub fn send_cred_answer(
        &self,
        request_id: String,
        answer: &str,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_cred_answer(request_id, io_name(answer, "answer")?, ms(now_ms)?))
    }
    /// `host_lock` with a lock statement `{statement, signature}`: `{id,
    /// frame}`.
    #[wasm_bindgen(js_name = sendHostLock)]
    pub fn send_host_lock(&self, lock: JsValue, now_ms: f64) -> JsResult<JsValue> {
        ok(self
            .0
            .send_host_lock(io_js(lock, SIGNED, "lock")?, ms(now_ms)?))
    }
    /// `unlock_begin`: `{id, frame}`.
    #[wasm_bindgen(js_name = sendUnlockBegin)]
    pub fn send_unlock_begin(&self, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_unlock_begin(ms(now_ms)?))
    }
    /// The statement that turns commands on at this host, for this
    /// connection: a `CommandRequest`.
    #[wasm_bindgen(js_name = commandsOnRequest)]
    pub fn commands_on_request(
        &self,
        log: &MembershipLog,
        now_ms: f64,
    ) -> JsResult<CommandRequest> {
        err(self.0.commands_on_request(log.0.clone(), ms(now_ms)?)).map(CommandRequest)
    }
    /// The statement that runs `text` in the folder of the session: a
    /// `CommandRequest` with a new run id.
    #[wasm_bindgen(js_name = commandRunRequest)]
    pub fn command_run_request(
        &self,
        log: &MembershipLog,
        session_id: String,
        text: String,
        now_ms: f64,
    ) -> JsResult<CommandRequest> {
        err(self
            .0
            .command_run_request(log.0.clone(), session_id, text, ms(now_ms)?))
        .map(CommandRequest)
    }
    /// The statement of a `!` command of the chat, which the agent of the
    /// session runs: a `CommandRequest`. `text` is the whole message with its
    /// `!`; the blanks around it are left out.
    #[wasm_bindgen(js_name = chatCommandRequest)]
    pub fn chat_command_request(
        &self,
        log: &MembershipLog,
        session_id: String,
        text: String,
        now_ms: f64,
    ) -> JsResult<CommandRequest> {
        err(self
            .0
            .chat_command_request(log.0.clone(), session_id, text, ms(now_ms)?))
        .map(CommandRequest)
    }
    /// The signed statement `{statement, signature}` of `chatCommandRequest`,
    /// sent as the prompt it says, its request id the statement's `runId`:
    /// `{id, frame}`.
    #[wasm_bindgen(js_name = submitChatCommand)]
    pub fn submit_chat_command(&self, command: JsValue, now_ms: f64) -> JsResult<JsValue> {
        ok(self
            .0
            .submit_chat_command(io_js(command, SIGNED, "command")?, ms(now_ms)?))
    }
    /// `commands_set`: on with a signed statement `{statement, signature}`,
    /// off with `null`: `{id, frame}`; only to a host listing
    /// `host.commands`, as the four below.
    #[wasm_bindgen(js_name = sendCommandsSet)]
    pub fn send_commands_set(&self, on: JsValue, now_ms: f64) -> JsResult<JsValue> {
        ok(self
            .0
            .send_commands_set(io_js_opt(on, SIGNED, "on")?, ms(now_ms)?))
    }
    /// `command_open`, `null` for no session any more: `{id, frame}`.
    #[wasm_bindgen(js_name = sendCommandOpen)]
    pub fn send_command_open(&self, session_id: Option<String>, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_command_open(session_id, ms(now_ms)?))
    }
    /// `command_run` with a signed statement `{statement, signature}`: `{id,
    /// frame}`.
    #[wasm_bindgen(js_name = sendCommandRun)]
    pub fn send_command_run(&self, command: JsValue, now_ms: f64) -> JsResult<JsValue> {
        ok(self
            .0
            .send_command_run(io_js(command, SIGNED, "command")?, ms(now_ms)?))
    }
    /// `command_stop`: `{id, frame}`.
    #[wasm_bindgen(js_name = sendCommandStop)]
    pub fn send_command_stop(
        &self,
        session_id: String,
        run_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.send_command_stop(session_id, run_id, ms(now_ms)?))
    }
    /// `command_read`, `from` a number (a byte of the whole output): `{id,
    /// frame}`.
    #[wasm_bindgen(js_name = sendCommandRead)]
    pub fn send_command_read(
        &self,
        session_id: String,
        run_id: String,
        from: f64,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_command_read(session_id, run_id, count(from, "from")?, ms(now_ms)?))
    }
    /// `work_resume` (a task Paused with its turn over goes to its agent
    /// again): `{id, frame}`; only to a host listing `host.work`.
    #[wasm_bindgen(js_name = sendWorkResume)]
    pub fn send_work_resume(
        &self,
        task_id: String,
        request_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.send_work_resume(task_id, request_id, ms(now_ms)?))
    }
    /// `work_done` (a task Paused with its turn over is done as it
    /// stands): `{id, frame}`; only to a host listing `host.work`.
    #[wasm_bindgen(js_name = sendWorkDone)]
    pub fn send_work_done(
        &self,
        task_id: String,
        request_id: String,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.send_work_done(task_id, request_id, ms(now_ms)?))
    }
    /// `work_cancel` of the task or the message `itemId`, answered with
    /// its status: `{id, frame}`; only to a host listing `host.work`.
    #[wasm_bindgen(js_name = sendWorkCancel)]
    pub fn send_work_cancel(&self, item_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_work_cancel(item_id, ms(now_ms)?))
    }
    /// `work_query`, a task's status: `{id, frame}`; only to a host
    /// listing `host.work`.
    #[wasm_bindgen(js_name = sendWorkQuery)]
    pub fn send_work_query(&self, task_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_work_query(task_id, ms(now_ms)?))
    }
    /// `message_query`, a message's status (with its content for a message
    /// to `astation`): `{id, frame}`; only to a host listing
    /// `host.messages`.
    #[wasm_bindgen(js_name = sendMessageQuery)]
    pub fn send_message_query(&self, message_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_message_query(message_id, ms(now_ms)?))
    }
    /// `work_interrupt` of the task `taskId`'s running turn, with a
    /// rollback task under `rollbackTaskId` (else `undefined`), answered
    /// with the task's status: `{id, frame}`; only to a host listing
    /// `host.work`, and with a rollback `host.interrupt_rollback` too.
    #[wasm_bindgen(js_name = sendWorkInterrupt)]
    pub fn send_work_interrupt(
        &self,
        task_id: String,
        rollback_task_id: Option<String>,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_work_interrupt(task_id, rollback_task_id, ms(now_ms)?))
    }
    /// `activity_list` after the cursor `after` (0 for the start), of one
    /// group with `groupId` (else `undefined`): `{id, frame}`; only to
    /// a host listing `host.activity`.
    #[wasm_bindgen(js_name = sendActivityList)]
    pub fn send_activity_list(
        &self,
        group_id: Option<String>,
        after: f64,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .send_activity_list(group_id, count(after, "after")?, ms(now_ms)?))
    }
    /// `schedule_list`, every schedule of the host: `{id, frame}`; only to a
    /// host listing `host.schedules`, as the three below.
    #[wasm_bindgen(js_name = sendScheduleList)]
    pub fn send_schedule_list(&self, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_schedule_list(ms(now_ms)?))
    }
    /// `schedule_get`, one schedule with its whole text and its last runs:
    /// `{id, frame}`.
    #[wasm_bindgen(js_name = sendScheduleGet)]
    pub fn send_schedule_get(&self, schedule_id: String, now_ms: f64) -> JsResult<JsValue> {
        ok(self.0.send_schedule_get(schedule_id, ms(now_ms)?))
    }
    /// `schedule_put`: makes a schedule (`rev` 0, with `timing` `{everyMs,
    /// lengthMs, firstAt?}` and `session` `{sessionId, processGen}`) or
    /// changes one (its `rev`, `timing` or `undefined`, no `session`): `{id,
    /// frame}`.
    #[wasm_bindgen(js_name = sendSchedulePut)]
    #[allow(clippy::too_many_arguments)]
    pub fn send_schedule_put(
        &self,
        schedule_id: String,
        request_id: String,
        rev: f64,
        text: String,
        run_ms: f64,
        timing: JsValue,
        session: JsValue,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.send_schedule_put(
            schedule_id,
            request_id,
            count(rev, "rev")?,
            text,
            ms(run_ms)?,
            io_js_opt(timing, TIMING, "timing")?,
            io_js_opt(session, LIVE_SESSION, "session")?,
            ms(now_ms)?,
        ))
    }
    /// `schedule_act` (`pause`, `resume`, `renew`, `let_end`, `end`): `{id,
    /// frame}`.
    #[wasm_bindgen(js_name = sendScheduleAct)]
    pub fn send_schedule_act(
        &self,
        schedule_id: String,
        request_id: String,
        rev: f64,
        act: &str,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.send_schedule_act(
            schedule_id,
            request_id,
            count(rev, "rev")?,
            io_name(act, "act")?,
            ms(now_ms)?,
        ))
    }
}

// ------------------------------------------------ software keys (bots)

#[cfg(feature = "software-keys")]
#[wasm_bindgen]
pub struct SoftwareKeyStore(Arc<crate::provider::SoftwareKeyStore>);

#[cfg(feature = "software-keys")]
impl Default for SoftwareKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "software-keys")]
#[wasm_bindgen]
impl SoftwareKeyStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> SoftwareKeyStore {
        SoftwareKeyStore(crate::provider::SoftwareKeyStore::new())
    }
    #[wasm_bindgen(js_name = insertP256)]
    pub fn insert_p256(&self, key_id: String, secret: Vec<u8>) -> JsResult<()> {
        err(self.0.insert_p256(key_id, secret))
    }
    #[wasm_bindgen(js_name = insertEd25519)]
    pub fn insert_ed25519(&self, key_id: String, seed: Vec<u8>) -> JsResult<()> {
        err(self.0.insert_ed25519(key_id, seed))
    }
    #[wasm_bindgen(js_name = insertX25519)]
    pub fn insert_x25519(&self, key_id: String, secret: Vec<u8>) -> JsResult<()> {
        err(self.0.insert_x25519(key_id, secret))
    }
    pub fn generate(&self, key_id: String, alg_name: &str) -> JsResult<JsValue> {
        ok(self.0.generate(key_id, alg(alg_name)?))
    }
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self, key_id: String) -> JsResult<JsValue> {
        ok(self.0.public_key_of(key_id))
    }
}

#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = sealKBackup)]
pub fn seal_k_backup(
    account_id: String,
    genesis_hash: String,
    blob_version: f64,
    recovery_alg: &str,
    recovery_raw: Vec<u8>,
    keys: JsValue,
) -> JsResult<String> {
    err(crate::kit::seal_k_backup(
        account_id,
        genesis_hash,
        ms(blob_version)?,
        key(recovery_alg, recovery_raw)?,
        account_keys(keys)?,
    ))
}

// ------------------------------------------- publishing (bots, tests)

#[wasm_bindgen]
pub struct EntryPublisher(Arc<crate::publish::EntryPublisher>);

impl Default for EntryPublisher {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl EntryPublisher {
    #[wasm_bindgen(constructor)]
    pub fn new() -> EntryPublisher {
        EntryPublisher(crate::publish::EntryPublisher::new())
    }
    pub fn resume(prepared_json: String) -> JsResult<EntryPublisher> {
        Ok(EntryPublisher(err(
            crate::publish::EntryPublisher::resume(prepared_json),
        )?))
    }
    pub fn prepare(&self, log: &MembershipLog, body_json: String) -> JsResult<()> {
        err(self.0.prepare(log.0.clone(), body_json))
    }
    #[wasm_bindgen(js_name = preparedJson)]
    pub fn prepared_json(&self) -> Option<String> {
        self.0.prepared_json()
    }
    pub fn outstanding(&self) -> JsResult<JsValue> {
        to_js(&self.0.outstanding())
    }
    #[cfg(feature = "software-keys")]
    pub fn sign(
        &self,
        store: &SoftwareKeyStore,
        key_id: String,
        cosign_kit: Option<RecoveryKit>,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .sign_with(&*store.0, &key_id, cosign_kit.as_ref().map(|k| &*k.0)))
    }
    #[wasm_bindgen(js_name = replyStored)]
    pub fn reply_stored(&self, log: &MembershipLog, now: JsValue) -> JsResult<JsValue> {
        ok(self.0.reply_stored(log.0.clone(), clock(now)?))
    }
    #[wasm_bindgen(js_name = replyConflict)]
    pub fn reply_conflict(
        &self,
        log: &MembershipLog,
        h: JsValue,
        entries: Vec<String>,
        more: bool,
        now: JsValue,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .reply_conflict(log.0.clone(), head(h)?, entries, more, clock(now)?))
    }
}

/// What became of the entry in a saved writer state `KBackupWriter.resume`
/// refuses: `{type: "nothing" | "unsigned" | "committed" | "lost" |
/// "unanswered" | "behind", seq?}` against `log`, the relay's log verified
/// to its head. Never resend such a state's bytes.
#[wasm_bindgen(js_name = kBackupSavedEntry)]
pub fn k_backup_saved_entry(saved_json: String, log: &MembershipLog) -> JsResult<JsValue> {
    ok(crate::publish::k_backup_saved_entry(
        saved_json,
        log.0.clone(),
    ))
}

#[wasm_bindgen]
pub struct KBackupWriter(Arc<crate::publish::KBackupWriter>);

#[wasm_bindgen]
impl KBackupWriter {
    /// `pruned`: kids of the newest committed `k_backup` the job drops on
    /// purpose (trailing ones after its current kid); `[]` keeps them all.
    /// `relist`: kids of `kids` that backup doesn't list that it lists
    /// again, after its kids; `[]` re-lists none.
    pub fn start(
        log: &MembershipLog,
        kids: Vec<String>,
        pruned: Vec<String>,
        relist: Vec<String>,
        recovery_alg: &str,
        recovery_raw: Vec<u8>,
        signer: String,
    ) -> JsResult<KBackupWriter> {
        Ok(KBackupWriter(err(crate::publish::KBackupWriter::start(
            log.0.clone(),
            kids,
            pruned,
            relist,
            key(recovery_alg, recovery_raw)?,
            signer,
        ))?))
    }
    /// A writer resumed from its persisted `preparedJson()`.
    pub fn resume(saved_json: String) -> JsResult<KBackupWriter> {
        Ok(KBackupWriter(err(crate::publish::KBackupWriter::resume(
            saved_json,
        ))?))
    }
    /// The durable state: persist it after every call, before the step.
    #[wasm_bindgen(js_name = preparedJson)]
    pub fn prepared_json(&self) -> Option<String> {
        self.0.prepared_json()
    }
    pub fn step(&self) -> JsResult<JsValue> {
        to_js(&self.0.step())
    }
    pub fn sealed(
        &self,
        log: &MembershipLog,
        envelope_json: String,
        signed_at: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.sealed(log.0.clone(), envelope_json, ms(signed_at)?))
    }
    #[cfg(feature = "software-keys")]
    pub fn sign(&self, store: &SoftwareKeyStore, key_id: String) -> JsResult<JsValue> {
        ok(self.0.sign_with(&*store.0, &key_id))
    }
    #[wasm_bindgen(js_name = putReply)]
    pub fn put_reply(&self, log: &MembershipLog, max_occupied: Option<f64>) -> JsResult<JsValue> {
        let max = max_occupied.map(ms).transpose()?;
        ok(self.0.put_reply(log.0.clone(), max))
    }
    #[wasm_bindgen(js_name = appendStored)]
    pub fn append_stored(
        &self,
        log: &MembershipLog,
        now: JsValue,
        signed_at: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .append_stored(log.0.clone(), clock(now)?, ms(signed_at)?))
    }
    #[wasm_bindgen(js_name = appendConflict)]
    pub fn append_conflict(
        &self,
        log: &MembershipLog,
        h: JsValue,
        entries: Vec<String>,
        more: bool,
        now: JsValue,
        signed_at: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.append_conflict(
            log.0.clone(),
            head(h)?,
            entries,
            more,
            clock(now)?,
            ms(signed_at)?,
        ))
    }
    pub fn fetched(
        &self,
        log: &MembershipLog,
        entries: Vec<String>,
        more: bool,
        now: JsValue,
        signed_at: f64,
    ) -> JsResult<JsValue> {
        ok(self
            .0
            .fetched(log.0.clone(), entries, more, clock(now)?, ms(signed_at)?))
    }
    pub fn restart(&self) -> JsResult<JsValue> {
        ok(self.0.restart())
    }
}

/// A phone's grant for a browser key (a bot or a test holding the issuer's
/// key in a software store; a real phone uses the native binding).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = issueBrowserGrant)]
#[allow(clippy::too_many_arguments)]
pub fn issue_browser_grant(
    log: &MembershipLog,
    store: &SoftwareKeyStore,
    issuer_key_id: String,
    issuer: String,
    browser_key_raw: Vec<u8>,
    host_id: String,
    host_trust_gen: f64,
    session_id: Option<String>,
    ops: Vec<String>,
    issued_at: f64,
    expires_at: f64,
) -> JsResult<String> {
    err(crate::push::issue_browser_grant_with(
        &log.0,
        &*store.0,
        &issuer_key_id,
        &issuer,
        &key("p256", browser_key_raw)?,
        &host_id,
        ms(host_trust_gen)?,
        session_id.as_deref(),
        &ops,
        ms(issued_at)?,
        ms(expires_at)?,
    ))
}

/// Host role: a seen signed with `host_channel_key` from a software store.
#[cfg(all(feature = "software-keys", feature = "host"))]
#[wasm_bindgen(js_name = signSeen)]
pub fn sign_seen(
    store: &SoftwareKeyStore,
    host_key_id: String,
    approval: JsValue,
    created_at: f64,
    device_id: String,
    seen_at: f64,
) -> JsResult<String> {
    err(crate::push::sign_seen_with(
        &*store.0,
        &host_key_id,
        &approval_ref(approval)?,
        ms(created_at)?,
        &device_id,
        ms(seen_at)?,
    ))
}

// ------------------------------------- mail between hosts (host role; planned)

/// `v` is a plain object with exactly the keys `fields` (serde-wasm-bindgen
/// reads only the fields a struct names, so a misspelled one would pass
/// unread).
#[cfg(all(feature = "software-keys", feature = "host"))]
fn mail_keys_only(v: &JsValue, fields: &[&str], what: &str) -> JsResult<()> {
    use wasm_bindgen::JsCast;
    let object = v
        .dyn_ref::<js_sys::Object>()
        .ok_or_else(|| bad(&format!("{what} is an object")))?;
    for key in js_sys::Object::keys(object).iter() {
        let key = key.as_string().unwrap_or_default();
        if !fields.contains(&key.as_str()) {
            return Err(bad(&format!("{what}: unknown field {key}")));
        }
    }
    Ok(())
}

/// `{hostId, hostTrustGen}`.
#[cfg(all(feature = "software-keys", feature = "host"))]
fn mail_host(v: JsValue, what: &str) -> JsResult<crate::mailbox::MailHostData> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct H {
        host_id: String,
        host_trust_gen: f64,
    }
    mail_keys_only(&v, &["hostId", "hostTrustGen"], what)?;
    let h: H = serde_wasm_bindgen::from_value(v)
        .map_err(|_| bad(&format!("{what} {{hostId, hostTrustGen}}")))?;
    Ok(crate::mailbox::MailHostData {
        host_id: h.host_id,
        host_trust_gen: ms(h.host_trust_gen)?,
    })
}

/// A body's fields as JS passes them: `{accountId, genesisHash, sender,
/// recipient, encKid, id, createdAt, expiresAt, signedAtHead: {seq, hash},
/// item?: {kind, groupId}}` (`item` an envelope's only).
#[cfg(all(feature = "software-keys", feature = "host"))]
fn mail_fields(v: JsValue) -> JsResult<crate::host_mail::MailFieldsData> {
    let get =
        |k: &str| js_sys::Reflect::get(&v, &JsValue::from_str(k)).unwrap_or(JsValue::UNDEFINED);
    mail_keys_only(
        &v,
        &[
            "accountId",
            "genesisHash",
            "sender",
            "recipient",
            "encKid",
            "id",
            "createdAt",
            "expiresAt",
            "signedAtHead",
            "item",
        ],
        "mail fields",
    )?;
    let text = |k: &str| {
        get(k)
            .as_string()
            .ok_or_else(|| bad(&format!("mail fields: {k} is a string")))
    };
    let time = |k: &str| {
        get(k)
            .as_f64()
            .ok_or_else(|| bad(&format!("mail fields: {k} is a number")))
            .and_then(ms)
    };
    let head_value = get("signedAtHead");
    mail_keys_only(&head_value, &["seq", "hash"], "signedAtHead")?;
    Ok(crate::host_mail::MailFieldsData {
        account_id: text("accountId")?,
        genesis_hash: text("genesisHash")?,
        sender: mail_host(get("sender"), "sender")?,
        recipient: mail_host(get("recipient"), "recipient")?,
        enc_kid: text("encKid")?,
        id: text("id")?,
        created_at: time("createdAt")?,
        expires_at: time("expiresAt")?,
        signed_at_head: head(head_value)?,
        item: serde_wasm_bindgen::from_value(get("item"))
            .map_err(|_| bad("mail fields: item {kind, groupId}"))?,
    })
}

/// `{hostId, hostTrustGen, keys: [{keyId, encKid}], generated: [encKid]}`.
#[cfg(all(feature = "software-keys", feature = "host"))]
fn mail_recipient(v: JsValue) -> JsResult<crate::host_mail::MailRecipientData> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct K {
        key_id: String,
        enc_kid: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct R {
        host_id: String,
        host_trust_gen: f64,
        keys: Vec<K>,
        generated: Vec<String>,
    }
    mail_keys_only(
        &v,
        &["hostId", "hostTrustGen", "keys", "generated"],
        "recipient",
    )?;
    let r: R = serde_wasm_bindgen::from_value(v).map_err(|_| {
        bad("recipient {hostId, hostTrustGen, keys: [{keyId, encKid}], generated: [encKid]}")
    })?;
    Ok(crate::host_mail::MailRecipientData {
        host_id: r.host_id,
        host_trust_gen: ms(r.host_trust_gen)?,
        keys: r
            .keys
            .into_iter()
            .map(|k| crate::host_mail::MailKeyData {
                key_id: k.key_id,
                enc_kid: k.enc_kid,
            })
            .collect(),
        generated: r.generated,
    })
}

/// `{recipient: {hostId, hostTrustGen}, itemId}`.
#[cfg(all(feature = "software-keys", feature = "host"))]
fn mail_outbox(v: JsValue) -> JsResult<crate::host_mail::MailOutboxData> {
    let get =
        |k: &str| js_sys::Reflect::get(&v, &JsValue::from_str(k)).unwrap_or(JsValue::UNDEFINED);
    mail_keys_only(&v, &["recipient", "itemId"], "outbox")?;
    Ok(crate::host_mail::MailOutboxData {
        recipient: mail_host(get("recipient"), "outbox recipient")?,
        item_id: get("itemId")
            .as_string()
            .ok_or_else(|| bad("outbox: itemId is a string"))?,
    })
}

/// Host role: an `atem-envelope` sealed to `recipientEncRaw` (an X25519 host
/// encryption key) and signed with the software store's `hostKeyId`
/// (`seal_envelope`).
#[cfg(all(feature = "software-keys", feature = "host"))]
#[wasm_bindgen(js_name = sealEnvelope)]
pub fn seal_envelope(
    store: &SoftwareKeyStore,
    host_key_id: String,
    fields: JsValue,
    plain_json: String,
    recipient_enc_raw: Vec<u8>,
) -> JsResult<String> {
    err(crate::host_mail::seal_envelope_with(
        &*store.0,
        &host_key_id,
        &mail_fields(fields)?,
        &plain_json,
        &key("x25519", recipient_enc_raw)?,
    ))
}

/// Host role: an `atem-result` (`seal_result`).
#[cfg(all(feature = "software-keys", feature = "host"))]
#[wasm_bindgen(js_name = sealResult)]
pub fn seal_result(
    store: &SoftwareKeyStore,
    host_key_id: String,
    fields: JsValue,
    plain_json: String,
    recipient_enc_raw: Vec<u8>,
) -> JsResult<String> {
    err(crate::host_mail::seal_result_with(
        &*store.0,
        &host_key_id,
        &mail_fields(fields)?,
        &plain_json,
        &key("x25519", recipient_enc_raw)?,
    ))
}

/// `sealEnvelope` with the ephemeral `DeriveKeyPair(ikmE)` (known-answer
/// vectors only).
#[cfg(all(feature = "software-keys", feature = "test-vectors", feature = "host"))]
#[wasm_bindgen(js_name = sealEnvelopeWithIkm)]
pub fn seal_envelope_with_ikm(
    store: &SoftwareKeyStore,
    host_key_id: String,
    fields: JsValue,
    plain_json: String,
    recipient_enc_raw: Vec<u8>,
    ikm_e: Vec<u8>,
) -> JsResult<String> {
    err(crate::host_mail::seal_envelope_with_ikm_with(
        &*store.0,
        &host_key_id,
        &mail_fields(fields)?,
        &plain_json,
        &key("x25519", recipient_enc_raw)?,
        &ikm_e,
    ))
}

/// `sealResult` with the ephemeral `DeriveKeyPair(ikmE)` (known-answer
/// vectors only).
#[cfg(all(feature = "software-keys", feature = "test-vectors", feature = "host"))]
#[wasm_bindgen(js_name = sealResultWithIkm)]
pub fn seal_result_with_ikm(
    store: &SoftwareKeyStore,
    host_key_id: String,
    fields: JsValue,
    plain_json: String,
    recipient_enc_raw: Vec<u8>,
    ikm_e: Vec<u8>,
) -> JsResult<String> {
    err(crate::host_mail::seal_result_with_ikm_with(
        &*store.0,
        &host_key_id,
        &mail_fields(fields)?,
        &plain_json,
        &key("x25519", recipient_enc_raw)?,
        &ikm_e,
    ))
}

/// Host role: the receiver's checks 1 to 6 (`open_envelope`): `{type:
/// "open", plainJson, sender}`, `{type: "pending", hostId, hostTrustGen}`,
/// `{type: "refused", reason, evidence}`, `{type: "refused_authenticated",
/// objectId, reason, senderHost: {hostId, hostTrustGen}}` or `{type:
/// "unavailable", code, detail}`.
#[cfg(all(feature = "software-keys", feature = "host"))]
#[wasm_bindgen(js_name = openEnvelope)]
pub fn open_envelope(
    object_json: String,
    log: &MembershipLog,
    me: JsValue,
    store: &SoftwareKeyStore,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(crate::host_mail::open_envelope_with(
        &object_json,
        &log.0,
        &mail_recipient(me)?,
        &*store.0,
        ms(now_ms)?,
    ))
}

/// A native envelope's fields as JS passes them: `{accountId,
/// genesisHash, deviceId, recipient: {hostId, hostTrustGen}, encKid, id,
/// createdAt, expiresAt, signedAtHead: {seq, hash}}` (known-answer vectors
/// only).
#[cfg(all(feature = "software-keys", feature = "test-vectors"))]
fn native_fields(v: JsValue) -> JsResult<crate::native_mail::NativeFieldsData> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct H {
        host_id: String,
        host_trust_gen: f64,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Head {
        seq: f64,
        hash: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct F {
        account_id: String,
        genesis_hash: String,
        device_id: String,
        recipient: H,
        enc_kid: String,
        id: String,
        created_at: f64,
        expires_at: f64,
        signed_at_head: Head,
    }
    let f: F = serde_wasm_bindgen::from_value(v).map_err(|_| bad("native fields"))?;
    Ok(crate::native_mail::NativeFieldsData {
        account_id: f.account_id,
        genesis_hash: f.genesis_hash,
        device_id: f.device_id,
        recipient: crate::mailbox::MailHostData {
            host_id: f.recipient.host_id,
            host_trust_gen: ms(f.recipient.host_trust_gen)?,
        },
        enc_kid: f.enc_kid,
        id: f.id,
        created_at: ms(f.created_at)?,
        expires_at: ms(f.expires_at)?,
        signed_at_head: crate::types::LogHead {
            seq: ms(f.signed_at_head.seq)?,
            hash: f.signed_at_head.hash,
        },
    })
}

/// A native envelope of the given fields with the ephemeral
/// `DeriveKeyPair(ikmE)` (`seal_native_envelope_with_ikm`; known-answer
/// vectors only).
#[cfg(all(feature = "software-keys", feature = "test-vectors"))]
#[wasm_bindgen(js_name = sealNativeEnvelopeWithIkm)]
pub fn seal_native_envelope_with_ikm(
    store: &SoftwareKeyStore,
    auth_key_id: String,
    fields: JsValue,
    plain_json: String,
    recipient_enc_raw: Vec<u8>,
    ikm_e: Vec<u8>,
) -> JsResult<String> {
    err(crate::native_mail::seal_with_ikm_with(
        &*store.0,
        &auth_key_id,
        &native_fields(fields)?,
        &plain_json,
        &key("x25519", recipient_enc_raw)?,
        &ikm_e,
    ))
}

/// Host role: the receiver's checks 1 to 6 of a native envelope
/// (`open_native_envelope`): `{type: "open", plainJson, sender}`, `{type:
/// "pending", deviceId}`, `{type: "refused", reason, evidence}`, `{type:
/// "refused_authenticated", objectId, reason, deviceId, closed}` (`closed`
/// `{taskId, workflowId, expiresAt}` or `null`) or `{type: "unavailable",
/// code, detail}`.
#[cfg(all(feature = "software-keys", feature = "host"))]
#[wasm_bindgen(js_name = openNativeEnvelope)]
pub fn open_native_envelope(
    object_json: String,
    log: &MembershipLog,
    me: JsValue,
    store: &SoftwareKeyStore,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(crate::native_mail::open_native_envelope_with(
        &object_json,
        &log.0,
        &mail_recipient(me)?,
        &*store.0,
        ms(now_ms)?,
    ))
}

/// Host role: the sending host's check of a result (`accept_result`): as
/// `openEnvelope`, with `{type: "accepted", plainJson, sender}` and `{type:
/// "not_delivered", plainJson, sender, reason}` for a verified result.
#[cfg(all(feature = "software-keys", feature = "host"))]
#[wasm_bindgen(js_name = acceptResult)]
pub fn accept_result(
    object_json: String,
    log: &MembershipLog,
    me: JsValue,
    outbox: JsValue,
    store: &SoftwareKeyStore,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(crate::host_mail::accept_result_with(
        &object_json,
        &log.0,
        &mail_recipient(me)?,
        &mail_outbox(outbox)?,
        &*store.0,
        ms(now_ms)?,
    ))
}

// ------------------------------------------------------- unlock custody

/// A record of the custody exports from a plain object with exactly the
/// fields `fields` (a misspelled optional field is refused, never read as
/// absent).
fn io_js<T: serde::de::DeserializeOwned>(v: JsValue, fields: &[&str], what: &str) -> JsResult<T> {
    only_fields(&v, fields, what)?;
    serde_wasm_bindgen::from_value(v).map_err(|e| bad(&format!("{what}: {e}")))
}

/// An optional record: `undefined` or `null` is none.
fn io_js_opt<T: serde::de::DeserializeOwned>(
    v: JsValue,
    fields: &[&str],
    what: &str,
) -> JsResult<Option<T>> {
    if v.is_undefined() || v.is_null() {
        return Ok(None);
    }
    io_js(v, fields, what).map(Some)
}

/// A unit enum of the custody exports from its snake_case name.
fn io_name<T: serde::de::DeserializeOwned>(name: &str, what: &str) -> JsResult<T> {
    serde_wasm_bindgen::from_value(JsValue::from_str(name))
        .map_err(|_| bad(&format!("{what}: unknown {name:?}")))
}

const FLOOR: &[&str] = &["hostTrustGen", "epoch", "bodyHash"];
const ROTATION: &[&str] = &[
    "accountId",
    "genesisHash",
    "hostId",
    "hostTrustGen",
    "unlockAuthPub",
    "epoch",
    "storageKid",
    "prevStorageKid",
    "createdAt",
    "signedAtHead",
];
const DENIED: &[&str] = &["code", "reason", "revoked", "held"];
const GRANT: &[&str] = &["statement", "signature", "encappedKey", "ciphertext"];
const SIGNED: &[&str] = &["statement", "signature"];
const TIMING: &[&str] = &["everyMs", "lengthMs", "firstAt"];
const LIVE_SESSION: &[&str] = &["sessionId", "processGen"];

fn rotation(v: JsValue) -> JsResult<crate::custody::CustodyRotation> {
    io_js(v, ROTATION, "rotation")
}

fn floor_opt(v: JsValue) -> JsResult<Option<crate::custody::CustodyFloor>> {
    io_js_opt(v, FLOOR, "floor")
}

fn unlock_plain(v: JsValue) -> JsResult<crate::custody::UnlockPlain> {
    io_js(v, &["requestHash"], "hinted {requestHash}")
}

fn grant_wire(v: JsValue) -> JsResult<crate::custody::UnlockGrantWire> {
    io_js(v, GRANT, "grant")
}

fn denied(v: JsValue) -> JsResult<crate::custody::UnlockDenied> {
    // `held`'s own fields are both required: a misspelling fails.
    io_js(v, DENIED, "denied")
}

/// `{type: "grant", grant}` or `{type: "denied", denied}`.
fn answer_body(v: JsValue) -> JsResult<crate::custody::UnlockAnswerBody> {
    use crate::custody::UnlockAnswerBody;
    use wasm_bindgen::JsCast;
    const WHAT: &str = "answer {type: grant | denied, grant | denied}";
    let kind = js_sys::Reflect::get(&v, &JsValue::from_str("type"))
        .ok()
        .and_then(|k| k.as_string())
        .ok_or_else(|| bad(WHAT))?;
    let field = match kind.as_str() {
        "grant" => "grant",
        "denied" => "denied",
        _ => return Err(bad(WHAT)),
    };
    only_fields(&v, &["type", field], WHAT)?;
    let inner = js_sys::Reflect::get(&v, &JsValue::from_str(field)).map_err(|_| bad(WHAT))?;
    if inner.dyn_ref::<js_sys::Object>().is_none() {
        return Err(bad(WHAT));
    }
    Ok(match field {
        "grant" => UnlockAnswerBody::Grant {
            grant: grant_wire(inner)?,
        },
        _ => UnlockAnswerBody::Denied {
            denied: denied(inner)?,
        },
    })
}

fn confirmed(v: Vec<String>) -> JsResult<Vec<crate::custody::UnlockConfirmation>> {
    v.iter()
        .map(|c| io_name(c, "confirmation (fresh or stale_key)"))
        .collect()
}

/// The custody object's strict read (`custody_parse`).
#[wasm_bindgen(js_name = custodyParse)]
pub fn custody_parse(object_json: String) -> JsResult<JsValue> {
    ok(crate::custody::custody_parse(object_json))
}

/// The seal's HPKE `info` (`custody_seal_info`): `rotation` `{accountId,
/// genesisHash, hostId, hostTrustGen, unlockAuthPub, epoch, storageKid,
/// prevStorageKid?, createdAt, signedAtHead: {seq, hash}}`, `custodian`
/// `{deviceId, encKid}`.
#[wasm_bindgen(js_name = custodySealInfo)]
pub fn custody_seal_info(rotation_: JsValue, custodian: JsValue) -> JsResult<Vec<u8>> {
    err(crate::custody::custody_seal_info(
        rotation(rotation_)?,
        io_js(custodian, &["deviceId", "encKid"], "custodian")?,
    ))
}

/// `key_check` of a 32-byte storage key under a rotation.
#[wasm_bindgen(js_name = custodyKeyCheck)]
pub fn custody_key_check(rotation_: JsValue, storage_key: Vec<u8>) -> JsResult<String> {
    err(crate::custody::custody_key_check(
        rotation(rotation_)?,
        storage_key,
    ))
}

/// `SHA-256(enc([enc, ct]))`.
#[wasm_bindgen(js_name = custodySealedHash)]
pub fn custody_sealed_hash(enc: Vec<u8>, ct: Vec<u8>) -> String {
    crate::custody::custody_sealed_hash(enc, ct)
}

/// Every custodian at the log's head.
#[wasm_bindgen(js_name = custodyCustodians)]
pub fn custody_custodians(log: &MembershipLog) -> JsResult<JsValue> {
    to_js(&crate::custody::custody_custodians(log.0.clone()))
}

/// A device id's standing at the log's head (a string: `custodian`,
/// `not_p256`, `not_manager`, `service`, `pending`, `cancelled`, `removed`,
/// `absent`).
#[wasm_bindgen(js_name = custodyStanding)]
pub fn custody_standing(log: &MembershipLog, device_id: String) -> JsResult<JsValue> {
    to_js(&crate::custody::custody_standing(log.0.clone(), device_id))
}

/// A custodian's clock: the larger of its wall clock and its high-water
/// mark.
#[wasm_bindgen(js_name = custodianNow)]
pub fn custodian_now(wall_ms: f64, high_water_ms: f64) -> JsResult<f64> {
    Ok(crate::custody::custodian_now(ms(wall_ms)?, ms(high_water_ms)?) as f64)
}

/// The floor raised to a read's (`custody_floor_raise`): `{floor, moved}`.
#[wasm_bindgen(js_name = custodyFloorRaise)]
pub fn custody_floor_raise(current: JsValue, read: JsValue) -> JsResult<JsValue> {
    ok(crate::custody::custody_floor_raise(
        floor_opt(current)?,
        io_js(read, FLOOR, "floor")?,
    ))
}

/// A copy that passed a custodian's checks 1 to 13: open its seal, then
/// `finishOpen`.
#[wasm_bindgen]
pub struct CustodyCheckedCopy(Arc<crate::custody::CustodyCheckedCopy>);

#[wasm_bindgen]
impl CustodyCheckedCopy {
    pub fn info(&self) -> Vec<u8> {
        self.0.info()
    }
    pub fn enc(&self) -> Vec<u8> {
        self.0.enc()
    }
    pub fn ct(&self) -> Vec<u8> {
        self.0.ct()
    }
    pub fn object(&self) -> JsResult<JsValue> {
        to_js(&self.0.object())
    }
    /// Steps 14 and 15 on what the open gave (`undefined`: it didn't open).
    #[wasm_bindgen(js_name = finishOpen)]
    pub fn finish_open(&self, opened: Option<Vec<u8>>) -> JsResult<JsValue> {
        ok(self.0.finish_open(opened))
    }
}

/// A custodian's checks 2 to 13 of a copy (`custody_check_copy`); `floor`
/// `undefined` before its first read of the host.
#[wasm_bindgen(js_name = custodyCheckCopy)]
pub fn custody_check_copy(
    log: &MembershipLog,
    object_json: String,
    reader: String,
    floor: JsValue,
    now_ms: f64,
) -> JsResult<CustodyCheckedCopy> {
    Ok(CustodyCheckedCopy(err(
        crate::custody::custody_check_copy(
            log.0.clone(),
            object_json,
            reader,
            floor_opt(floor)?,
            ms(now_ms)?,
        ),
    )?))
}

/// A whole read with an X25519 key of a software store (tests and tools: a
/// custodian's `enc_key` is never a software key).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = custodyReadCopy)]
pub fn custody_read_copy(
    store: &SoftwareKeyStore,
    log: &MembershipLog,
    object_json: String,
    reader: String,
    floor: JsValue,
    now_ms: f64,
    enc_key_id: String,
) -> JsResult<JsValue> {
    let floor = floor_opt(floor)?;
    ok(crate::custody::read_copy_with(
        &*store.0,
        &log.0,
        &object_json,
        &reader,
        floor.as_ref(),
        ms(now_ms)?,
        &enc_key_id,
    ))
}

/// The bridge's check (`custody_check_bridge`): the receiver's new floor.
#[wasm_bindgen(js_name = custodyCheckBridge)]
#[allow(clippy::too_many_arguments)]
pub fn custody_check_bridge(
    log: &MembershipLog,
    object_json: String,
    handing: String,
    receiver: String,
    floor: JsValue,
    now_ms: f64,
    storage_key: Vec<u8>,
) -> JsResult<JsValue> {
    ok(crate::custody::custody_check_bridge(
        log.0.clone(),
        object_json,
        handing,
        receiver,
        floor_opt(floor)?,
        ms(now_ms)?,
        storage_key,
    ))
}

/// The Station's put check (`custody_put_check`), the slot's bytes as a
/// `Uint8Array`: `{outcome, reason, slot, stored, slotUnreadable}`, `stored`
/// a `Uint8Array`.
#[wasm_bindgen(js_name = custodyPutCheck)]
pub fn custody_put_check(
    object_json: String,
    link_host: String,
    log: &MembershipLog,
    slot: Option<Vec<u8>>,
) -> JsResult<JsValue> {
    to_js(&crate::custody::custody_put_check(
        object_json,
        link_host,
        log.0.clone(),
        slot,
    ))
}

/// The slot a put's object names (`null` when it doesn't read).
#[wasm_bindgen(js_name = custodySlotOf)]
pub fn custody_slot_of(object_json: String) -> JsResult<JsValue> {
    to_js(&crate::custody::custody_slot_of(object_json))
}

/// Whether the Station keeps a stored copy (its bytes, a `Uint8Array`) at
/// its head (`custody_station_keeps`); `slot` `{hostId, deviceId}`.
#[wasm_bindgen(js_name = custodyStationKeeps)]
pub fn custody_station_keeps(slot: JsValue, copy: Vec<u8>, log: &MembershipLog) -> JsResult<bool> {
    Ok(crate::custody::custody_station_keeps(
        io_js(slot, &["hostId", "deviceId"], "slot")?,
        copy,
        log.0.clone(),
    ))
}

/// The label of the Station's per-device read challenge.
#[wasm_bindgen(js_name = custodyReadLabel)]
pub fn custody_read_label() -> String {
    crate::custody::custody_read_label()
}

/// The label of an app's request to its Station for memory, skill and
/// vault rows (reserved: the request is Astation's format).
#[wasm_bindgen(js_name = rowsRequestLabel)]
pub fn rows_request_label() -> String {
    crate::custody::rows_request_label()
}

/// The label of a custodian's report to its Station that a host was
/// unlocked (reserved: the report is Astation's format).
#[wasm_bindgen(js_name = hostUnlockedLabel)]
pub fn host_unlocked_label() -> String {
    crate::custody::host_unlocked_label()
}

/// `atem-unlock-request-v1`'s one reader: its fields, `time` a `bigint`.
#[wasm_bindgen(js_name = unlockRequestParse)]
pub fn unlock_request_parse(statement: Vec<u8>) -> JsResult<JsValue> {
    ok_big(crate::custody::unlock_request_parse(statement))
}

/// `SHA-256` of a request's statement.
#[wasm_bindgen(js_name = unlockRequestHash)]
pub fn unlock_request_hash(statement: Vec<u8>) -> String {
    crate::custody::unlock_request_hash(statement)
}

/// The HPKE `info` of a key released to a request's `e_pub`.
#[wasm_bindgen(js_name = unlockInfo)]
pub fn unlock_info(
    account: String,
    device_id: String,
    storage_kid: String,
    request_hash: String,
) -> JsResult<Vec<u8>> {
    err(crate::custody::unlock_info(
        account,
        device_id,
        storage_kid,
        request_hash,
    ))
}

/// A request every check of a custodian passed.
#[wasm_bindgen]
pub struct CheckedUnlockRequest(Arc<crate::custody::CheckedUnlockRequest>);

#[wasm_bindgen]
impl CheckedUnlockRequest {
    /// The request's fields, `time` a `bigint`.
    pub fn request(&self) -> JsResult<JsValue> {
        to_js_big(&self.0.request())
    }
    pub fn statement(&self) -> Vec<u8> {
        self.0.statement()
    }
    #[wasm_bindgen(js_name = requestHash)]
    pub fn request_hash(&self) -> String {
        self.0.request_hash()
    }
    pub fn held(&self) -> JsResult<JsValue> {
        to_js(&self.0.held())
    }
    pub fn custodian(&self) -> String {
        self.0.custodian()
    }
    /// `"prompt"`, `"stale"`, or `undefined` for an automatic unlock.
    pub fn mode(&self) -> JsResult<JsValue> {
        to_js(&self.0.mode())
    }
    /// `{type: "prompt"}`, `{type: "stale_key_prompt", staleKey: {days,
    /// host, date, text}}` or `{type: "auto_release"}`.
    pub fn verdict(&self) -> JsResult<JsValue> {
        to_js(&self.0.verdict())
    }
    pub fn confirmations(&self) -> JsResult<JsValue> {
        to_js(&self.0.confirmations())
    }
}

/// A custodian's checks of an unlock request (`unlock_check_request`);
/// `mode` `"prompt"` or `"stale"`. A refusal throws `kind:
/// "custody"` with `denied`, the answer to send.
#[wasm_bindgen(js_name = unlockCheckRequest)]
#[allow(clippy::too_many_arguments)]
pub fn unlock_check_request(
    log: &MembershipLog,
    custodian: String,
    held_json: Option<String>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    now_ms: f64,
    mode: &str,
) -> JsResult<CheckedUnlockRequest> {
    Ok(CheckedUnlockRequest(err(
        crate::custody::unlock_check_request(
            log.0.clone(),
            custodian,
            held_json,
            statement,
            signature,
            ms(now_ms)?,
            io_name(mode, "mode (prompt or stale)")?,
        ),
    )?))
}

/// The release log's entry for a release from `heldJson`.
#[wasm_bindgen(js_name = unlockReleased)]
pub fn unlock_released(held_json: String, released_at: f64) -> JsResult<JsValue> {
    ok(crate::custody::unlock_released(held_json, ms(released_at)?))
}

/// The release log's alarm a newer copy raises (`null` for none); `log` an
/// array of `{hostTrustGen, epoch, storageKid, createdAt, releasedAt}`.
#[wasm_bindgen(js_name = unlockReleaseAlarm)]
pub fn unlock_release_alarm(log: JsValue, newer_json: String) -> JsResult<JsValue> {
    let entries = js_sys::Array::from(&log)
        .iter()
        .map(|e| {
            io_js(
                e,
                &[
                    "hostTrustGen",
                    "epoch",
                    "storageKid",
                    "createdAt",
                    "releasedAt",
                ],
                "release log entry",
            )
        })
        .collect::<JsResult<Vec<_>>>()?;
    ok(crate::custody::unlock_release_alarm(entries, newer_json))
}

/// A grant waiting for its signature (`UnlockGrantRequest`): built at the
/// custodian's list and clock; a WebCrypto or provider key signs
/// `signRequest().input` after the owner's confirmations, then `finish`
/// with the list and clock as they are after the prompt.
#[wasm_bindgen]
pub struct UnlockGrantRequest(Arc<crate::custody::UnlockGrantRequest>);

#[wasm_bindgen]
impl UnlockGrantRequest {
    #[wasm_bindgen(constructor)]
    pub fn new(
        log: &MembershipLog,
        checked: &CheckedUnlockRequest,
        storage_key: Vec<u8>,
        now_ms: f64,
        key_id: String,
    ) -> JsResult<UnlockGrantRequest> {
        Ok(UnlockGrantRequest(Arc::new(err(
            crate::custody::UnlockGrantRequest::new_for_js(
                &log.0,
                &checked.0,
                storage_key,
                ms(now_ms)?,
                key_id,
                None,
            ),
        )?)))
    }
    /// `new` with the HPKE ephemeral `DeriveKeyPair(ikmE)` (vectors only).
    #[cfg(feature = "test-vectors")]
    #[wasm_bindgen(js_name = withIkm)]
    pub fn with_ikm(
        log: &MembershipLog,
        checked: &CheckedUnlockRequest,
        storage_key: Vec<u8>,
        now_ms: f64,
        key_id: String,
        ikm_e: Vec<u8>,
    ) -> JsResult<UnlockGrantRequest> {
        Ok(UnlockGrantRequest(Arc::new(err(
            crate::custody::UnlockGrantRequest::new_for_js(
                &log.0,
                &checked.0,
                storage_key,
                ms(now_ms)?,
                key_id,
                Some(ikm_e),
            ),
        )?)))
    }
    /// Purpose `unlock_grant`, a fresh confirmation every time; `bodyJson`
    /// names the confirmations and the stale-key facts.
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self) -> JsResult<JsValue> {
        to_js(&self.0.sign_request())
    }
    pub fn statement(&self) -> JsResult<JsValue> {
        to_js(&self.0.statement())
    }
    #[wasm_bindgen(js_name = statementBytes)]
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.0.statement_bytes()
    }
    pub fn signer(&self) -> String {
        self.0.signer()
    }
    pub fn confirmations(&self) -> JsResult<JsValue> {
        to_js(&self.0.confirmations())
    }
    pub fn verdict(&self) -> JsResult<JsValue> {
        to_js(&self.0.verdict())
    }
    #[wasm_bindgen(js_name = staleKey)]
    pub fn stale_key(&self) -> JsResult<JsValue> {
        to_js(&self.0.stale_key())
    }
    #[wasm_bindgen(js_name = encappedKey)]
    pub fn encapped_key(&self) -> Vec<u8> {
        self.0.encapped_key()
    }
    pub fn ciphertext(&self) -> Vec<u8> {
        self.0.ciphertext()
    }
    /// The grant `{statement, signature, encappedKey, ciphertext}`, released
    /// only if the owner's `confirmed` (`["fresh"]`, `["fresh",
    /// "stale_key"]`) are the verdict's, the signature is the custodian's,
    /// and every check holds at `log` and `nowMs` after the prompt.
    pub fn finish(
        &self,
        signature: Vec<u8>,
        confirmed_: Vec<String>,
        log: &MembershipLog,
        now_ms: f64,
    ) -> JsResult<JsValue> {
        ok(self.0.finish(
            signature,
            confirmed(confirmed_)?,
            log.0.clone(),
            ms(now_ms)?,
        ))
    }
}

/// A grant signed at once with a key of a software store (tests and tools:
/// a custodian's key is never a software key).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signUnlockGrant)]
pub fn sign_unlock_grant(
    store: &SoftwareKeyStore,
    request: &UnlockGrantRequest,
    confirmed_: Vec<String>,
    log: &MembershipLog,
    now_ms: f64,
) -> JsResult<JsValue> {
    ok(request.0.sign_through(
        &*store.0,
        &confirmed(confirmed_)?,
        log.0.clone(),
        ms(now_ms)?,
    ))
}

/// A grant's statement read strictly.
#[wasm_bindgen(js_name = unlockGrantParse)]
pub fn unlock_grant_parse(statement: Vec<u8>) -> JsResult<JsValue> {
    ok(crate::custody::unlock_grant_parse(statement))
}

/// A grant `{statement, signature, encappedKey, ciphertext}` as its wire
/// JSON.
#[wasm_bindgen(js_name = unlockGrantToJson)]
pub fn unlock_grant_to_json(grant: JsValue) -> JsResult<String> {
    err(crate::custody::unlock_grant_to_json(grant_wire(grant)?))
}

/// A grant's wire JSON read strictly.
#[wasm_bindgen(js_name = unlockGrantFromJson)]
pub fn unlock_grant_from_json(json: String) -> JsResult<JsValue> {
    ok(crate::custody::unlock_grant_from_json(json))
}

/// A grant that passed the host's checks 1 to 4.
#[wasm_bindgen]
pub struct UnlockCheckedGrant(Arc<crate::custody::UnlockCheckedGrant>);

#[wasm_bindgen]
impl UnlockCheckedGrant {
    pub fn grant(&self) -> JsResult<JsValue> {
        to_js(&self.0.grant())
    }
    pub fn signer(&self) -> String {
        self.0.signer()
    }
    #[wasm_bindgen(js_name = storageKid)]
    pub fn storage_kid(&self) -> String {
        self.0.storage_kid()
    }
    pub fn info(&self) -> Vec<u8> {
        self.0.info()
    }
    #[wasm_bindgen(js_name = encappedKey)]
    pub fn encapped_key(&self) -> Vec<u8> {
        self.0.encapped_key()
    }
    pub fn ciphertext(&self) -> Vec<u8> {
        self.0.ciphertext()
    }
    /// Step 5 on what the open with `E` gave (`undefined`: it didn't open).
    #[wasm_bindgen(js_name = finishOpen)]
    pub fn finish_open(&self, opened: Option<Vec<u8>>) -> JsResult<Vec<u8>> {
        err(self.0.finish_open(opened))
    }
}

/// The host's check of a grant for its request in flight
/// (`unlock_check_grant`).
#[wasm_bindgen(js_name = unlockCheckGrant)]
pub fn unlock_check_grant(
    log: &MembershipLog,
    grant: JsValue,
    request: Vec<u8>,
    account_id: String,
    device_id: String,
) -> JsResult<UnlockCheckedGrant> {
    Ok(UnlockCheckedGrant(err(
        crate::custody::unlock_check_grant(
            log.0.clone(),
            grant_wire(grant)?,
            request,
            account_id,
            device_id,
        ),
    )?))
}

/// Whether a welcome's features list `host.unlock`.
#[wasm_bindgen(js_name = unlockAllowed)]
pub fn unlock_allowed(features: Vec<String>) -> bool {
    crate::custody::unlock_allowed(features)
}

/// `unlock_get`'s message.
#[wasm_bindgen(js_name = unlockGetMessage)]
pub fn unlock_get_message(id: String, unlock_id: String) -> JsResult<String> {
    err(crate::custody::unlock_get_message(id, unlock_id))
}

/// `unlock_answer`'s message, `body` `{type: "grant", grant}` or `{type:
/// "denied", denied}`.
#[wasm_bindgen(js_name = unlockAnswerMessage)]
pub fn unlock_answer_message(id: String, unlock_id: String, body: JsValue) -> JsResult<String> {
    err(crate::custody::unlock_answer_message(
        id,
        unlock_id,
        answer_body(body)?,
    ))
}

/// A denial `{code, reason}` (`code` snake_case, `reason` service text).
#[wasm_bindgen(js_name = unlockDenied)]
pub fn unlock_denied(code: &str, reason: String) -> JsResult<JsValue> {
    ok(crate::custody::unlock_denied(
        io_name(code, "denied code")?,
        reason,
    ))
}

/// An `unlock_pending` read from its message.
#[wasm_bindgen(js_name = unlockPendingRead)]
pub fn unlock_pending_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::custody::unlock_pending_read(message_json))
}

/// Whether a pending request is the hinted one.
#[wasm_bindgen(js_name = unlockPendingMatches)]
pub fn unlock_pending_matches(pending: JsValue, hinted: JsValue) -> JsResult<bool> {
    err(crate::custody::unlock_pending_matches(
        io_js(
            pending,
            &[
                "id",
                "re",
                "unlockId",
                "request",
                "signature",
                "requestHash",
                "ask",
            ],
            "pending",
        )?,
        unlock_plain(hinted)?,
    ))
}

/// An `unlock_result` read from its message.
#[wasm_bindgen(js_name = unlockResultRead)]
pub fn unlock_result_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::custody::unlock_result_read(message_json))
}

/// Host role: an `unlock_get` as the host reads it.
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = unlockGetRead)]
pub fn unlock_get_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::custody::unlock_get_read(message_json))
}

/// Host role: an `unlock_answer` as the host reads it, with its digest.
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = unlockAnswerRead)]
pub fn unlock_answer_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::custody::unlock_answer_read(message_json))
}

/// A verified `unlock_requested` hint.
#[wasm_bindgen]
pub struct UnlockHint(Arc<crate::push::UnlockHint>);

/// An `unlock_requested` hint's verification (`verify_unlock_hint`).
#[wasm_bindgen(js_name = verifyUnlockHint)]
pub fn verify_unlock_hint(
    hint_json: String,
    log: &MembershipLog,
    now_ms: f64,
    verifier: &str,
) -> JsResult<UnlockHint> {
    let verifier = match verifier {
        "client" => PushVerifier::Client,
        "relay" => PushVerifier::Relay,
        _ => return Err(bad("verifier is client or relay")),
    };
    Ok(UnlockHint(err(crate::push::verify_unlock_hint(
        hint_json,
        log.0.clone(),
        ms(now_ms)?,
        verifier,
    ))?))
}

#[wasm_bindgen]
impl UnlockHint {
    pub fn unlock(&self) -> JsResult<JsValue> {
        to_js(&self.0.unlock())
    }
    /// `{type: "open", deviceId, encKid, sealedHash}` or `{type:
    /// "resolved", reason, resolvedAt}`.
    pub fn state(&self) -> JsResult<JsValue> {
        to_js(&self.0.state())
    }
    #[wasm_bindgen(js_name = createdAt)]
    pub fn created_at(&self) -> f64 {
        self.0.created_at() as f64
    }
    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> f64 {
        self.0.expires_at() as f64
    }
    #[wasm_bindgen(js_name = ackJson)]
    pub fn ack_json(&self) -> String {
        self.0.ack_json()
    }
    pub fn json(&self) -> String {
        self.0.json()
    }
    #[wasm_bindgen(js_name = checkSealed)]
    pub fn check_sealed(&self) -> JsResult<()> {
        err(self.0.check_sealed())
    }
    /// The request's hash `{requestHash}`, opened with an X25519 key of a
    /// software store (tests and tools).
    #[cfg(feature = "software-keys")]
    pub fn open(
        &self,
        store: &SoftwareKeyStore,
        enc_key_id: String,
        device_id: String,
    ) -> JsResult<JsValue> {
        ok(self.0.open_with(&*store.0, &enc_key_id, &device_id))
    }
}

/// `custody_put{request_id, object}` (host → Station).
#[wasm_bindgen(js_name = relayCustodyPut)]
pub fn relay_custody_put(request_id: String, object_json: String) -> JsResult<String> {
    err(crate::station::relay_custody_put(request_id, object_json))
}

/// `custody_put_result{request_id, outcome, stored?}` (Station → host).
#[wasm_bindgen(js_name = relayCustodyPutResult)]
pub fn relay_custody_put_result(
    request_id: String,
    outcome: String,
    stored_json: Option<String>,
) -> JsResult<String> {
    err(crate::station::relay_custody_put_result(
        request_id,
        outcome,
        stored_json,
    ))
}

/// `custody_put_result` from the Station's answer (`custodyPutCheck`'s
/// object as it came back).
#[wasm_bindgen(js_name = relayCustodyPutAnswer)]
pub fn relay_custody_put_answer(request_id: String, answer: JsValue) -> JsResult<String> {
    err(crate::station::relay_custody_put_answer(
        request_id,
        io_js(
            answer,
            &["outcome", "reason", "slot", "stored", "slotUnreadable"],
            "answer",
        )?,
    ))
}

/// Whether a `custody_put_result` answers a `custody_put` (the same
/// `request_id`).
#[wasm_bindgen(js_name = relayCustodyPutResultAnswers)]
pub fn relay_custody_put_result_answers(put: String, result: String) -> JsResult<bool> {
    err(crate::station::relay_custody_put_result_answers(
        put, result,
    ))
}

// ------------------------------------------------- `ask`, automatic unlock

fn unlock_ask(v: JsValue) -> JsResult<crate::auto_unlock::UnlockAsk> {
    io_js(v, &["by", "machine"], "ask")
}

/// A custodian's check of a host's machine proof
/// (`auto_unlock::verify_machine_proof`); `proof` `{type: "secure_enclave" |
/// "tpm2", sig}` or `{type: "fingerprint", value}`. Throws `kind:
/// "custody"` with the refusal as `code`.
#[wasm_bindgen(js_name = verifyMachineProof)]
pub fn verify_machine_proof(
    log: &MembershipLog,
    host_id: String,
    request_hash: String,
    proof: JsValue,
) -> JsResult<()> {
    err(crate::auto_unlock::verify_machine_proof(
        log.0.clone(),
        host_id,
        request_hash,
        serde_wasm_bindgen::from_value(proof).map_err(|e| bad(&format!("proof: {e}")))?,
    ))
}

/// Whether a custodian's app grants a request by itself
/// (`auto_unlock::unlock_check_request_auto`): `ask` as `unlockPendingRead`
/// gave it, `evidence` `{ownChannel, lock, highestSeen, sameNetwork,
/// onlyLink}` (`highestSeen` a bigint or a number), `lock` the Station's
/// answer, `{type: "statement", signed: {statement, signature}}` or
/// `{type: "has_none"}`: when it didn't answer, don't call this, ask a
/// person. A member left out throws. `{type: "release", checked}`, `checked` the
/// `CheckedUnlockRequest` to build the grant from, or `{type: "ask_person",
/// condition, reason}`. A refusal throws as `unlockCheckRequest`'s does.
#[wasm_bindgen(js_name = unlockCheckRequestAuto)]
#[allow(clippy::too_many_arguments)]
pub fn unlock_check_request_auto(
    log: &MembershipLog,
    custodian: String,
    held_json: Option<String>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    now_ms: f64,
    ask: JsValue,
    evidence: JsValue,
) -> JsResult<JsValue> {
    use crate::auto_unlock::AutoUnlock;
    const EVIDENCE: &[&str] = &[
        "ownChannel",
        "lock",
        "highestSeen",
        "sameNetwork",
        "onlyLink",
    ];
    let decided = js_sys::Object::new();
    let set = |key: &str, value: JsValue| js_sys::Reflect::set(&decided, &key.into(), &value);
    match err(crate::auto_unlock::unlock_check_request_auto(
        log.0.clone(),
        custodian,
        held_json,
        statement,
        signature,
        ms(now_ms)?,
        unlock_ask(ask)?,
        io_js(evidence, EVIDENCE, "evidence")?,
    ))? {
        AutoUnlock::Release { checked } => {
            set("type", "release".into())?;
            set("checked", CheckedUnlockRequest(checked).into())?;
        }
        AutoUnlock::AskPerson { condition, reason } => {
            set("type", "ask_person".into())?;
            set("condition", condition.into())?;
            set("reason", reason.into())?;
        }
    }
    Ok(decided.into())
}

/// Host role: what a hardware key signs for one unlock request
/// (`auto_unlock::machine_proof_input`).
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = machineProofInput)]
pub fn machine_proof_input(
    account: String,
    host_id: String,
    request_hash: String,
) -> JsResult<Vec<u8>> {
    err(crate::auto_unlock::machine_proof_input(
        account,
        host_id,
        request_hash,
    ))
}

/// Host role: the proof from a hardware key's signature, `kind`
/// `"secure_enclave"` or `"tpm2"` (`auto_unlock::machine_proof_signed`).
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = machineProofSigned)]
pub fn machine_proof_signed(kind: String, signature: Vec<u8>) -> JsResult<JsValue> {
    ok(crate::auto_unlock::machine_proof_signed(kind, signature))
}

/// Host role: the `unlock_pending` that answers `re`
/// (`auto_unlock::unlock_pending_message`).
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = unlockPendingMessage)]
pub fn unlock_pending_message(
    re: String,
    unlock_id: String,
    request: Vec<u8>,
    signature: Vec<u8>,
    ask: JsValue,
) -> JsResult<String> {
    err(crate::auto_unlock::unlock_pending_message(
        re,
        unlock_id,
        request,
        signature,
        unlock_ask(ask)?,
    ))
}

// ---------------------------- credential requests and a host's lock state

/// An access request read strictly from its JSON
/// (`cred_requests::cred_request_read`): `{requestId, reference, why,
/// sessionId, groupId, repo, createdAt, expiresAt}`, an absent one `null`.
#[wasm_bindgen(js_name = credRequestRead)]
pub fn cred_request_read(json: String) -> JsResult<JsValue> {
    ok(crate::cred_requests::cred_request_read(json))
}

/// A verified `cred_requested` hint.
#[wasm_bindgen]
pub struct CredRequestHint(Arc<crate::cred_requests::CredRequestHint>);

/// A `cred_requested` hint's verification
/// (`cred_requests::verify_cred_request_hint`).
#[wasm_bindgen(js_name = verifyCredRequestHint)]
pub fn verify_cred_request_hint(
    hint_json: String,
    log: &MembershipLog,
    now_ms: f64,
    verifier: &str,
) -> JsResult<CredRequestHint> {
    let verifier = match verifier {
        "client" => PushVerifier::Client,
        "relay" => PushVerifier::Relay,
        _ => return Err(bad("verifier is client or relay")),
    };
    Ok(CredRequestHint(err(
        crate::cred_requests::verify_cred_request_hint(
            hint_json,
            log.0.clone(),
            ms(now_ms)?,
            verifier,
        ),
    )?))
}

#[wasm_bindgen]
impl CredRequestHint {
    /// `{accountId, genesisHash, hostId, hostTrustGen, requestId}`.
    pub fn request(&self) -> JsResult<JsValue> {
        to_js(&self.0.request())
    }
    /// `{type: "open", deviceId, encKid, sealedHash}` or `{type:
    /// "resolved", reason, resolvedAt}`.
    pub fn state(&self) -> JsResult<JsValue> {
        to_js(&self.0.state())
    }
    #[wasm_bindgen(js_name = createdAt)]
    pub fn created_at(&self) -> f64 {
        self.0.created_at() as f64
    }
    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> f64 {
        self.0.expires_at() as f64
    }
    #[wasm_bindgen(js_name = ackJson)]
    pub fn ack_json(&self) -> String {
        self.0.ack_json()
    }
    pub fn json(&self) -> String {
        self.0.json()
    }
    #[wasm_bindgen(js_name = checkSealed)]
    pub fn check_sealed(&self) -> JsResult<()> {
        err(self.0.check_sealed())
    }
    /// The request (as `credRequestRead`'s), opened with an X25519 key of a
    /// software store (tests and tools).
    #[cfg(feature = "software-keys")]
    pub fn open(
        &self,
        store: &SoftwareKeyStore,
        enc_key_id: String,
        device_id: String,
    ) -> JsResult<JsValue> {
        ok(self.0.open_with(&*store.0, &enc_key_id, &device_id))
    }
}

/// A `cred_requests_result` read from its message: `{id, re, requests}`.
#[wasm_bindgen(js_name = credRequestsResultRead)]
pub fn cred_requests_result_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::cred_requests::cred_requests_result_read(
        message_json,
    ))
}

/// A `cred_answer_result` read from its message: `{id, re, requestId,
/// outcome}`, `outcome` `"recorded"` or `"ended"`.
#[wasm_bindgen(js_name = credAnswerResultRead)]
pub fn cred_answer_result_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::cred_requests::cred_answer_result_read(message_json))
}

/// A `host_lock_result` read from its message: `{id, re, counter}`.
#[wasm_bindgen(js_name = hostLockResultRead)]
pub fn host_lock_result_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::cred_requests::host_lock_result_read(message_json))
}

#[cfg(feature = "host")]
const CRED_REQUEST: &[&str] = &[
    "requestId",
    "reference",
    "why",
    "sessionId",
    "groupId",
    "repo",
    "createdAt",
    "expiresAt",
];

/// Host role: a request's canonical JSON (`cred_requests::cred_request_json`).
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = credRequestJson)]
pub fn cred_request_json(request: JsValue) -> JsResult<String> {
    err(crate::cred_requests::cred_request_json(io_js(
        request,
        CRED_REQUEST,
        "request",
    )?))
}

/// Host role: one of the four `host.creds` requests as the host reads it:
/// `{type: "cred_requests" | "cred_answer" | "host_lock" | "unlock_begin",
/// id, …}`.
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = credsRequestRead)]
pub fn creds_request_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::cred_requests::creds_request_read(message_json))
}

/// Host role: the answer to the `cred_requests` `re`.
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = credRequestsResultMessage)]
pub fn cred_requests_result_message(re: String, requests: Vec<JsValue>) -> JsResult<String> {
    let requests = requests
        .into_iter()
        .map(|request| io_js(request, CRED_REQUEST, "request"))
        .collect::<JsResult<Vec<_>>>()?;
    err(crate::cred_requests::cred_requests_result_message(
        re, requests,
    ))
}

/// Host role: the answer to the `cred_answer` `re`.
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = credAnswerResultMessage)]
pub fn cred_answer_result_message(
    re: String,
    request_id: String,
    outcome: &str,
) -> JsResult<String> {
    err(crate::cred_requests::cred_answer_result_message(
        re,
        request_id,
        io_name(outcome, "outcome")?,
    ))
}

/// Host role: the answer to the `host_lock` `re`.
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = hostLockResultMessage)]
pub fn host_lock_result_message(re: String, counter: u64) -> JsResult<String> {
    err(crate::cred_requests::host_lock_result_message(re, counter))
}

/// Host role: a lock state's canonical JSON
/// (`cred_requests::cred_state_json`).
#[cfg(feature = "host")]
#[wasm_bindgen(js_name = credStateJson)]
pub fn cred_state_json(state: JsValue) -> JsResult<String> {
    err(crate::cred_requests::cred_state_json(io_js(
        state,
        &["state", "since", "cause", "by", "lock", "defaults", "tools"],
        "state",
    )?))
}

/// The vectors only: a `cred` state read strictly
/// (`cred_requests::cred_state_read`).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = credStateRead)]
pub fn cred_state_read(json: String) -> JsResult<JsValue> {
    ok(crate::cred_requests::cred_state_read(json))
}

// ------------------------------------------------------ K rotation v2

fn key_mode(name: &str) -> JsResult<crate::account_key::KeyModeKind> {
    use crate::account_key::KeyModeKind;
    match name {
        "enabling" => Ok(KeyModeKind::Enabling),
        "on" => Ok(KeyModeKind::On),
        _ => Err(bad("mode is enabling or on")),
    }
}

fn key_host(v: JsValue) -> JsResult<crate::account_key::KeyHost> {
    io_js(v, &["deviceId", "devicePub"], "host")
}

fn key_state(v: JsValue) -> JsResult<crate::account_key::KeySignedState> {
    io_js(v, &["statement", "signature"], "state")
}

fn key_state_opt(v: JsValue) -> JsResult<Option<crate::account_key::KeySignedState>> {
    if v.is_undefined() || v.is_null() {
        Ok(None)
    } else {
        key_state(v).map(Some)
    }
}

fn key_grant(v: JsValue) -> JsResult<crate::account_key::KeyGrantWire> {
    io_js(
        v,
        &["statement", "signature", "encappedKey", "ciphertext"],
        "grant",
    )
}

fn key_grants(v: JsValue) -> JsResult<Vec<crate::account_key::KeyGrantWire>> {
    if !js_sys::Array::is_array(&v) {
        return Err(bad("grants is an array"));
    }
    js_sys::Array::from(&v).iter().map(key_grant).collect()
}

/// The current kid at the log's head (`kids[0]` of the newest `k_backup`),
/// or `undefined`: no key yet.
#[wasm_bindgen(js_name = keyCurrentKid)]
pub fn key_current_kid(log: &MembershipLog) -> Option<String> {
    crate::account_key::key_current_kid(log.0.clone())
}

/// Every kid the newest `k_backup` lists, current first.
#[wasm_bindgen(js_name = keyListedKids)]
pub fn key_listed_kids(log: &MembershipLog) -> Vec<String> {
    crate::account_key::key_listed_kids(log.0.clone())
}

/// A state or grant waiting for its signature
/// (`account_key::KeyStatementRequest`).
#[wasm_bindgen]
pub struct KeyStatementRequest(Arc<crate::account_key::KeyStatementRequest>);

/// A state of `kid` (`mode` `enabling` or `on`) by `signer`.
#[wasm_bindgen(js_name = keyStateRequest)]
pub fn key_state_request(
    log: &MembershipLog,
    signer: String,
    mode: &str,
    kid: String,
) -> JsResult<KeyStatementRequest> {
    Ok(KeyStatementRequest(err(
        crate::account_key::key_state_request(log.0.clone(), signer, key_mode(mode)?, kid),
    )?))
}

/// A grant of `kid`'s `K` (`key`, 32 bytes) to `host` (`{deviceId,
/// devicePub}`) by `signer`, sealed with a fresh ephemeral.
#[wasm_bindgen(js_name = keyGrantRequest)]
pub fn key_grant_request(
    log: &MembershipLog,
    signer: String,
    host: JsValue,
    kid: String,
    key: Vec<u8>,
) -> JsResult<KeyStatementRequest> {
    Ok(KeyStatementRequest(err(
        crate::account_key::key_grant_request(log.0.clone(), signer, key_host(host)?, kid, key),
    )?))
}

/// `keyGrantRequest` with the HPKE ephemeral `DeriveKeyPair(ikmE)` (the
/// vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = keyGrantRequestWithIkm)]
pub fn key_grant_request_with_ikm(
    log: &MembershipLog,
    signer: String,
    host: JsValue,
    kid: String,
    key: Vec<u8>,
    ikm_e: Vec<u8>,
) -> JsResult<KeyStatementRequest> {
    Ok(KeyStatementRequest(err(
        crate::account_key::key_grant_request_with_ikm(
            log.0.clone(),
            signer,
            key_host(host)?,
            kid,
            key,
            ikm_e,
        ),
    )?))
}

#[wasm_bindgen]
impl KeyStatementRequest {
    /// `{type: "state", fields}` or `{type: "grant", fields}`.
    pub fn statement(&self) -> JsResult<JsValue> {
        to_js(&self.0.statement())
    }
    #[wasm_bindgen(js_name = statementBytes)]
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.0.statement_bytes()
    }
    pub fn signer(&self) -> String {
        self.0.signer()
    }
    /// Purpose `key_state` or `key_grant`, both routine (no confirmation).
    #[wasm_bindgen(js_name = signingRequest)]
    pub fn signing_request(&self, key_id: String) -> JsResult<JsValue> {
        to_js(&self.0.signing_request(key_id))
    }
    /// `{type: "state", state}` or `{type: "grant", grant}`.
    pub fn finish(&self, signature: Vec<u8>) -> JsResult<JsValue> {
        ok(self.0.finish(signature))
    }
}

/// A key statement signed at once with a key of a software store (tests and
/// tools: a manager's key is never a software key).
#[cfg(feature = "software-keys")]
#[wasm_bindgen(js_name = signKeyStatement)]
pub fn sign_key_statement(
    store: &SoftwareKeyStore,
    key_id: String,
    request: &KeyStatementRequest,
) -> JsResult<JsValue> {
    ok(crate::account_key::sign_key_statement_with(
        &*store.0, &key_id, &request.0,
    ))
}

#[wasm_bindgen(js_name = keyStateParse)]
pub fn key_state_parse(statement: Vec<u8>) -> JsResult<JsValue> {
    ok(crate::account_key::key_state_parse(statement))
}

#[wasm_bindgen(js_name = keyGrantParse)]
pub fn key_grant_parse(statement: Vec<u8>) -> JsResult<JsValue> {
    ok(crate::account_key::key_grant_parse(statement))
}

/// A state judged against the log (the host's steps 1 to 5).
#[wasm_bindgen(js_name = keyCheckState)]
pub fn key_check_state(
    log: &MembershipLog,
    statement: Vec<u8>,
    signature: Vec<u8>,
) -> JsResult<JsValue> {
    ok(crate::account_key::key_check_state(
        log.0.clone(),
        statement,
        signature,
    ))
}

#[wasm_bindgen(js_name = keyGrantInfo)]
pub fn key_grant_info(
    account: String,
    device_id: String,
    device_pub: Vec<u8>,
    kid: String,
) -> JsResult<Vec<u8>> {
    err(crate::account_key::key_grant_info(
        account, device_id, device_pub, kid,
    ))
}

#[wasm_bindgen(js_name = keyStateToJson)]
pub fn key_state_to_json(state: JsValue) -> JsResult<String> {
    err(crate::account_key::key_state_to_json(key_state(state)?))
}

#[wasm_bindgen(js_name = keyGrantToJson)]
pub fn key_grant_to_json(grant: JsValue) -> JsResult<String> {
    err(crate::account_key::key_grant_to_json(key_grant(grant)?))
}

#[wasm_bindgen(js_name = keyGrantFromJson)]
pub fn key_grant_from_json(json: String) -> JsResult<JsValue> {
    ok(crate::account_key::key_grant_from_json(json))
}

/// A custodian's check of a host's migration report (`{kid, stateHash,
/// remaining, keyProof}`, `remaining` a non-negative safe integer) with `K`
/// of `kid`, for the `enabling` hashing to `stateHash` it expects.
#[wasm_bindgen(js_name = keyVerifyMigrationReport)]
pub fn key_verify_migration_report(
    key: Vec<u8>,
    account: String,
    device_id: String,
    kid: String,
    state_hash: String,
    report: JsValue,
) -> JsResult<bool> {
    err(crate::account_key::key_verify_migration_report(
        key,
        account,
        device_id,
        kid,
        state_hash,
        io_js(
            report,
            &["kid", "stateHash", "remaining", "keyProof"],
            "report",
        )?,
    ))
}

/// Host role and vectors (features `host`, `test-vectors`).
#[cfg(any(feature = "host", feature = "test-vectors"))]
#[wasm_bindgen(js_name = keyMigrationReport)]
pub fn key_migration_report(
    key: Vec<u8>,
    account: String,
    device_id: String,
    kid: String,
    state_hash: String,
    remaining: f64,
) -> JsResult<JsValue> {
    let remaining = ms(remaining).map_err(|_| bad("remaining is a non-negative safe integer"))?;
    ok(crate::account_key::key_migration_report(
        key, account, device_id, kid, state_hash, remaining,
    ))
}

#[wasm_bindgen(js_name = keysAllowed)]
pub fn keys_allowed(features: Vec<String>) -> bool {
    crate::account_key::keys_allowed(features)
}

#[wasm_bindgen(js_name = keyGetMessage)]
pub fn key_get_message(id: String) -> JsResult<String> {
    err(crate::account_key::key_get_message(id))
}

#[wasm_bindgen(js_name = keyPutMessage)]
pub fn key_put_message(id: String, state: JsValue, grants: JsValue) -> JsResult<String> {
    err(crate::account_key::key_put_message(
        id,
        key_state_opt(state)?,
        key_grants(grants)?,
    ))
}

#[wasm_bindgen(js_name = keyInfoRead)]
pub fn key_info_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::account_key::key_info_read(message_json))
}

#[wasm_bindgen(js_name = keyPutResultRead)]
pub fn key_put_result_read(message_json: String) -> JsResult<JsValue> {
    ok(crate::account_key::key_put_result_read(message_json))
}

/// A verified `key_needed` hint.
#[wasm_bindgen]
pub struct KeyHint(Arc<crate::push::KeyHint>);

/// A `key_needed` hint's verification (`verify_key_hint`).
#[wasm_bindgen(js_name = verifyKeyHint)]
pub fn verify_key_hint(
    hint_json: String,
    log: &MembershipLog,
    now_ms: f64,
    verifier: &str,
) -> JsResult<KeyHint> {
    let verifier = match verifier {
        "client" => PushVerifier::Client,
        "relay" => PushVerifier::Relay,
        _ => return Err(bad("verifier is client or relay")),
    };
    Ok(KeyHint(err(crate::push::verify_key_hint(
        hint_json,
        log.0.clone(),
        ms(now_ms)?,
        verifier,
    ))?))
}

#[wasm_bindgen]
impl KeyHint {
    pub fn need(&self) -> JsResult<JsValue> {
        to_js(&self.0.need())
    }
    /// `{type: "open", deviceId, encKid, sealedHash}` or `{type:
    /// "resolved", reason, resolvedAt}`.
    pub fn state(&self) -> JsResult<JsValue> {
        to_js(&self.0.state())
    }
    #[wasm_bindgen(js_name = createdAt)]
    pub fn created_at(&self) -> f64 {
        self.0.created_at() as f64
    }
    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> f64 {
        self.0.expires_at() as f64
    }
    #[wasm_bindgen(js_name = ackJson)]
    pub fn ack_json(&self) -> String {
        self.0.ack_json()
    }
    pub fn json(&self) -> String {
        self.0.json()
    }
    #[wasm_bindgen(js_name = checkSealed)]
    pub fn check_sealed(&self) -> JsResult<()> {
        err(self.0.check_sealed())
    }
    /// `{kid, need}`, opened with an X25519 key of a software store (tests
    /// and tools).
    #[cfg(feature = "software-keys")]
    pub fn open(
        &self,
        store: &SoftwareKeyStore,
        enc_key_id: String,
        device_id: String,
    ) -> JsResult<JsValue> {
        ok(self.0.open_with(&*store.0, &enc_key_id, &device_id))
    }
}

/// A verified `astation_message` hint.
#[wasm_bindgen]
pub struct AstationMessageHint(Arc<crate::push::AstationMessageHint>);

/// An `astation_message` hint's verification
/// (`verify_astation_message_hint`).
#[wasm_bindgen(js_name = verifyAstationMessageHint)]
pub fn verify_astation_message_hint(
    hint_json: String,
    log: &MembershipLog,
    now_ms: f64,
    verifier: &str,
) -> JsResult<AstationMessageHint> {
    let verifier = match verifier {
        "client" => PushVerifier::Client,
        "relay" => PushVerifier::Relay,
        _ => return Err(bad("verifier is client or relay")),
    };
    Ok(AstationMessageHint(err(
        crate::push::verify_astation_message_hint(hint_json, log.0.clone(), ms(now_ms)?, verifier),
    )?))
}

#[wasm_bindgen]
impl AstationMessageHint {
    /// `{accountId, genesisHash, hostId, hostTrustGen, hintId}`.
    pub fn hint(&self) -> JsResult<JsValue> {
        to_js(&self.0.hint())
    }
    #[wasm_bindgen(js_name = deviceId)]
    pub fn device_id(&self) -> String {
        self.0.device_id()
    }
    #[wasm_bindgen(js_name = encKid)]
    pub fn enc_kid(&self) -> String {
        self.0.enc_kid()
    }
    #[wasm_bindgen(js_name = sealedHash)]
    pub fn sealed_hash(&self) -> String {
        self.0.sealed_hash()
    }
    #[wasm_bindgen(js_name = createdAt)]
    pub fn created_at(&self) -> f64 {
        self.0.created_at() as f64
    }
    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> f64 {
        self.0.expires_at() as f64
    }
    #[wasm_bindgen(js_name = ackJson)]
    pub fn ack_json(&self) -> String {
        self.0.ack_json()
    }
    pub fn json(&self) -> String {
        self.0.json()
    }
    #[wasm_bindgen(js_name = checkSealed)]
    pub fn check_sealed(&self) -> JsResult<()> {
        err(self.0.check_sealed())
    }
    /// `{messageId, fromSession?, text}`, opened with an X25519 key of a
    /// software store (tests and tools).
    #[cfg(feature = "software-keys")]
    pub fn open(
        &self,
        store: &SoftwareKeyStore,
        enc_key_id: String,
        device_id: String,
    ) -> JsResult<JsValue> {
        ok(self.0.open_with(&*store.0, &enc_key_id, &device_id))
    }
}

// ------------------------------------- the field seal and repos documents

/// Seals `plain` as `record`'s `field` under the account key: the `e1.` text.
#[wasm_bindgen(js_name = fieldSeal)]
pub fn field_seal(
    kid: String,
    account_key: Vec<u8>,
    record: String,
    field: String,
    plain: Vec<u8>,
) -> JsResult<String> {
    err(crate::field_seal::field_seal(
        kid,
        account_key,
        record,
        field,
        plain,
    ))
}

/// `fieldSeal` with a given nonce (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = fieldSealWithNonce)]
pub fn field_seal_with_nonce(
    kid: String,
    account_key: Vec<u8>,
    record: String,
    field: String,
    plain: Vec<u8>,
    nonce: Vec<u8>,
) -> JsResult<String> {
    err(crate::field_seal::field_seal_with_nonce(
        kid,
        account_key,
        record,
        field,
        plain,
        nonce,
    ))
}

/// Opens an `e1.` text with the account key `kid` names.
#[wasm_bindgen(js_name = fieldOpen)]
pub fn field_open(
    kid: String,
    account_key: Vec<u8>,
    record: String,
    field: String,
    text: String,
) -> JsResult<Vec<u8>> {
    err(crate::field_seal::field_open(
        kid,
        account_key,
        record,
        field,
        text,
    ))
}

/// The kid an `e1.` text names.
#[wasm_bindgen(js_name = fieldKid)]
pub fn field_kid(text: String) -> JsResult<String> {
    err(crate::field_seal::field_kid(text))
}

/// A new repos document with a fresh salt: `{groupId, repos, labels,
/// document, reposHash}`.
#[wasm_bindgen(js_name = groupReposBuild)]
pub fn group_repos_build(group_id: String, labels: Vec<String>) -> JsResult<JsValue> {
    ok(crate::group_repos::group_repos_build(group_id, labels))
}

/// `groupReposBuild` with a given salt (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = groupReposBuildWithSalt)]
pub fn group_repos_build_with_salt(
    group_id: String,
    salt: Vec<u8>,
    labels: Vec<String>,
) -> JsResult<JsValue> {
    ok(crate::group_repos::group_repos_build_with_salt(
        group_id, salt, labels,
    ))
}

/// Reads a document's bytes strictly.
#[wasm_bindgen(js_name = groupReposRead)]
pub fn group_repos_read(document: Vec<u8>) -> JsResult<JsValue> {
    ok(crate::group_repos::group_repos_read(document))
}

/// Lowercase hex SHA-256 of a document's exact bytes.
#[wasm_bindgen(js_name = groupReposHash)]
pub fn group_repos_hash(document: Vec<u8>) -> String {
    crate::group_repos::group_repos_hash(document)
}

/// Seals a document's exact bytes under the account key.
#[wasm_bindgen(js_name = groupReposSeal)]
pub fn group_repos_seal(kid: String, account_key: Vec<u8>, document: Vec<u8>) -> JsResult<String> {
    err(crate::group_repos::group_repos_seal(
        kid,
        account_key,
        document,
    ))
}

/// `groupReposSeal` with a given nonce (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = groupReposSealWithNonce)]
pub fn group_repos_seal_with_nonce(
    kid: String,
    account_key: Vec<u8>,
    document: Vec<u8>,
    nonce: Vec<u8>,
) -> JsResult<String> {
    err(crate::group_repos::group_repos_seal_with_nonce(
        kid,
        account_key,
        document,
        nonce,
    ))
}

/// Opens the sealed copy of a group's document: its bytes.
#[wasm_bindgen(js_name = groupReposOpen)]
pub fn group_repos_open(
    kid: String,
    account_key: Vec<u8>,
    group_id: String,
    text: String,
) -> JsResult<Vec<u8>> {
    err(crate::group_repos::group_repos_open(
        kid,
        account_key,
        group_id,
        text,
    ))
}

/// Checks an opened document against its signed group entry.
#[wasm_bindgen(js_name = groupReposAccept)]
pub fn group_repos_accept(
    document: Vec<u8>,
    repos_hash: String,
    group_id: String,
) -> JsResult<JsValue> {
    ok(crate::group_repos::group_repos_accept(
        document, repos_hash, group_id,
    ))
}

// ------------------------------------------ memory, skill and vault rows

fn row_scope(v: JsValue) -> JsResult<crate::rows::RowScopeData> {
    io_js(v, &["scope", "host", "group", "repo"], "scope")
}

/// The scope every host reads: `{scope, host, group, repo}`.
#[wasm_bindgen(js_name = rowScopeGlobal)]
pub fn row_scope_global() -> JsResult<JsValue> {
    to_js(&crate::rows::row_scope_global())
}

/// One host's scope, by its `atem_id`.
#[wasm_bindgen(js_name = rowScopeHost)]
pub fn row_scope_host(atem_id: String) -> JsResult<JsValue> {
    ok(crate::rows::row_scope_host(atem_id))
}

/// One group's scope, by its id.
#[wasm_bindgen(js_name = rowScopeGroup)]
pub fn row_scope_group(group_id: String) -> JsResult<JsValue> {
    ok(crate::rows::row_scope_group(group_id))
}

/// One repo's scope, by its repo key hashed under the account key.
#[wasm_bindgen(js_name = rowScopeRepo)]
pub fn row_scope_repo(kid: String, account_key: Vec<u8>, repo_key: String) -> JsResult<JsValue> {
    ok(crate::rows::row_scope_repo(kid, account_key, repo_key))
}

/// Reads a row's four scope fields strictly.
#[wasm_bindgen(js_name = rowScopeCheck)]
pub fn row_scope_check(scope: JsValue) -> JsResult<()> {
    err(crate::rows::row_scope_check(row_scope(scope)?))
}

/// Seals and hashes a fact's text: `{scope, content, contentHash}`.
#[wasm_bindgen(js_name = factSeal)]
pub fn fact_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    scope: JsValue,
    content: String,
) -> JsResult<JsValue> {
    ok(crate::rows::fact_seal(
        kid,
        account_key,
        id,
        row_scope(scope)?,
        content,
    ))
}

/// Opens a fact's sealed `content`.
#[wasm_bindgen(js_name = factOpen)]
pub fn fact_open(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    content: String,
) -> JsResult<String> {
    err(crate::rows::fact_open(kid, account_key, id, content))
}

/// Seals and hashes a skill version's `files` (`[{path, bytes}]`):
/// `{files, contentHash}`, `files` the `e1-text` row's object.
#[wasm_bindgen(js_name = skillSeal)]
pub fn skill_seal(
    kid: String,
    account_key: Vec<u8>,
    scope: JsValue,
    name: String,
    version: f64,
    files: JsValue,
) -> JsResult<JsValue> {
    let files = serde_wasm_bindgen::from_value(files)
        .map_err(|_| bad("a skill's files are [{path, bytes}]"))?;
    ok(crate::rows::skill_seal(
        kid,
        account_key,
        row_scope(scope)?,
        name,
        count(version, "a skill's version")?,
        files,
    ))
}

/// Opens the `files` object of an `e1-text` row: `[{path, bytes}]`, by path.
#[wasm_bindgen(js_name = skillOpen)]
pub fn skill_open(
    kid: String,
    account_key: Vec<u8>,
    scope: JsValue,
    name: String,
    version: f64,
    files: JsValue,
) -> JsResult<JsValue> {
    let files = serde_wasm_bindgen::from_value(files)
        .map_err(|_| bad("an e1-text row's files are {<sealed path>: <sealed file>}"))?;
    ok(crate::rows::skill_open(
        kid,
        account_key,
        row_scope(scope)?,
        name,
        count(version, "a skill's version")?,
        files,
    ))
}

/// Seals the summary of the vault `id`.
#[wasm_bindgen(js_name = vaultSummarySeal)]
pub fn vault_summary_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    summary: String,
) -> JsResult<String> {
    err(crate::rows::vault_summary_seal(
        kid,
        account_key,
        id,
        summary,
    ))
}

/// Opens the sealed summary of the vault `id`.
#[wasm_bindgen(js_name = vaultSummaryOpen)]
pub fn vault_summary_open(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    text: String,
) -> JsResult<String> {
    err(crate::rows::vault_summary_open(kid, account_key, id, text))
}

/// Seals the content of an entry of the vault `id`.
#[wasm_bindgen(js_name = vaultEntrySeal)]
pub fn vault_entry_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    content: String,
) -> JsResult<String> {
    err(crate::rows::vault_entry_seal(kid, account_key, id, content))
}

/// Opens the sealed content of an entry of the vault `id`.
#[wasm_bindgen(js_name = vaultEntryOpen)]
pub fn vault_entry_open(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    text: String,
) -> JsResult<String> {
    err(crate::rows::vault_entry_open(kid, account_key, id, text))
}

/// The account keys `[{kid, k}]`; the ones read are wiped when another isn't
/// one.
fn account_keys(keys: JsValue) -> JsResult<Vec<crate::types::AccountKey>> {
    #[derive(Deserialize)]
    struct K {
        kid: String,
        #[serde(with = "serde_bytes")]
        k: Vec<u8>,
    }
    impl Drop for K {
        fn drop(&mut self) {
            self.k.zeroize();
        }
    }
    let keys: Vec<K> = serde_wasm_bindgen::from_value(keys).map_err(|_| bad("keys [{kid, k}]"))?;
    let taken = keys.into_iter().map(|mut key| crate::types::AccountKey {
        kid: std::mem::take(&mut key.kid),
        k: std::mem::take(&mut key.k),
    });
    Ok(taken.collect())
}

/// Seals the stored fact `row` (`{id, scope, content, contentHash}`) again
/// under the account key `kid` names: `{type: "unchanged"}`, `{type:
/// "rewrite", body}` or `{type: "unnamed_repo"}`. `keys` (`[{kid, k}]`) is that
/// key and each older one that no `on` has retired, never a retired one: a
/// removed device may have forged the row under it.
#[wasm_bindgen(js_name = factReseal)]
pub fn fact_reseal(
    keys: JsValue,
    kid: String,
    repo_keys: Vec<String>,
    row: JsValue,
) -> JsResult<JsValue> {
    let fields = ["id", "scope", "content", "contentHash"];
    let row = io_js(row, &fields, "a stored fact")?;
    let keys = account_keys(keys)?;
    ok(crate::rows::fact_reseal(keys, kid, repo_keys, row))
}

/// Seals the stored skill version `row` (`{scope, name, version, files,
/// contentHash}`) again, as `factReseal`.
#[wasm_bindgen(js_name = skillReseal)]
pub fn skill_reseal(
    keys: JsValue,
    kid: String,
    repo_keys: Vec<String>,
    row: JsValue,
) -> JsResult<JsValue> {
    let fields = ["scope", "name", "version", "files", "contentHash"];
    let row = io_js(row, &fields, "a stored skill version")?;
    let keys = account_keys(keys)?;
    ok(crate::rows::skill_reseal(keys, kid, repo_keys, row))
}

/// Seals the stored vault `row` (`{id, scope, summary, entries: [{entryNo,
/// version, content}]}`) again, as `factReseal`.
#[wasm_bindgen(js_name = vaultReseal)]
pub fn vault_reseal(
    keys: JsValue,
    kid: String,
    repo_keys: Vec<String>,
    row: JsValue,
) -> JsResult<JsValue> {
    let fields = ["id", "scope", "summary", "entries"];
    let row = io_js(row, &fields, "a stored vault")?;
    let keys = account_keys(keys)?;
    ok(crate::rows::vault_reseal(keys, kid, repo_keys, row))
}
