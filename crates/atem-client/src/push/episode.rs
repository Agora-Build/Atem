//! The three hints that ask every custodian at the host's head for something
//! until it is answered or ends (moved from `push.rs`).
use super::*;

/// The unlock an `unlock_requested` hint is about: the host's `unlock_id`
/// within the host's account, genesis and trust generation. A retry is a new
/// unlock with its own `unlock_id` (agreed with Astation, #234 7777373284
/// item 3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnlockKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The unlock's UUID v4 (`unlock_get`'s and `unlock_answer`'s
    /// `unlock_id`, and the link path's `unlockRequest.unlock_id`).
    pub unlock_id: String,
}

impl UnlockKey {
    /// The unlock `unlock_id` of host `host_id` (at `host_trust_gen`) of
    /// the account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, unlock_id: &str) -> Self {
        UnlockKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            unlock_id: unlock_id.into(),
        }
    }

    pub(super) fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("unlock_id".into(), json!(self.unlock_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    pub(super) fn read(o: &Map<String, Value>) -> Result<UnlockKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(UnlockKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            unlock_id: s("unlock_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("unlock_id"))
                }
            })?,
        })
    }
}

/// The need a `key_needed` hint is about: one episode of a host's need, its
/// `need_id` (a UUID v4 the host draws for each 15-minute episode) within
/// the host's account, genesis and trust generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyNeedKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The episode's UUID v4.
    pub need_id: String,
}

impl KeyNeedKey {
    /// The episode `need_id` of host `host_id` (at `host_trust_gen`) of the
    /// account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, need_id: &str) -> Self {
        KeyNeedKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            need_id: need_id.into(),
        }
    }

    pub(super) fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("need_id".into(), json!(self.need_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    pub(super) fn read(o: &Map<String, Value>) -> Result<KeyNeedKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(KeyNeedKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            need_id: s("need_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("need_id"))
                }
            })?,
        })
    }
}

/// The access request a `cred_requested` hint is about: its `request_id`
/// within the host's account, genesis and trust generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredRequestKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The request's UUID v4.
    pub request_id: String,
}

impl CredRequestKey {
    /// The request `request_id` of host `host_id` (at `host_trust_gen`) of the
    /// account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, request_id: &str) -> Self {
        CredRequestKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            request_id: request_id.into(),
        }
    }

    pub(super) fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("request_id".into(), json!(self.request_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    pub(super) fn read(o: &Map<String, Value>) -> Result<CredRequestKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(CredRequestKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            request_id: s("request_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("request_id"))
                }
            })?,
        })
    }
}

// ------------------------------------------- the unlock_requested hint

/// The sealed plaintext of an open `unlock_requested` hint:
/// `jcs({"request_hash": "<64 hex>"})`, the SHA-256 of the
/// `atem-unlock-request-v1` statement the host asks for. The custodian
/// checks the bytes `unlock_pending` hands it against it
/// ([`crate::session::unlock::UnlockPending::request_hash`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPlain {
    pub request_hash: Hash32,
}

impl UnlockPlain {
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            jcs(&json!({"request_hash": self.request_hash.to_hex()}))?.into_bytes(),
        ))
    }

    /// Exactly the canonical `{"request_hash"}`, 64 lowercase hex (anything
    /// else refused).
    fn parse(plain: &[u8]) -> Result<UnlockPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 1 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let parsed = UnlockPlain {
            request_hash: o
                .get("request_hash")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("request_hash"))
                .and_then(Hash32::from_hex)?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// Why an unlock ended: the resolved hint's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnlockReason {
    /// A custodian's grant opened the host's key.
    Granted,
    /// The owner denied it (`owner_denied`, "Deny" or "Deny and revoke").
    Denied,
    /// Its 300 s passed.
    Expired,
}

impl UnlockReason {
    pub const ALL: [UnlockReason; 3] = [
        UnlockReason::Granted,
        UnlockReason::Denied,
        UnlockReason::Expired,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            UnlockReason::Granted => "granted",
            UnlockReason::Denied => "denied",
            UnlockReason::Expired => "expired",
        }
    }

    /// Exactly one of the three.
    pub fn of_str(reason: &str) -> Option<UnlockReason> {
        UnlockReason::ALL.into_iter().find(|r| r.as_str() == reason)
    }

    /// What ended a run ([`crate::custody::unlock::UnlockRun::ended`]) as the
    /// resolved hint names it: a grant `granted`, the owner's denial
    /// `denied`, expiry `expired`.
    pub const fn of_end(ended: &Ended) -> UnlockReason {
        match ended {
            Ended::Granted { .. } => UnlockReason::Granted,
            Ended::OwnerDenied { .. } => UnlockReason::Denied,
            Ended::Expired => UnlockReason::Expired,
        }
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "unlock_requested", unlock_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: an alert's layout (11 fields) with
/// this kind and the `unlock_id`, so no kind's sealed part opens as
/// another's.
pub fn unlock_seal_info(
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        UNLOCK_KIND.as_bytes(),
        key.unlock_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// An unlock hint's window: `expires_at` after `created_at`, by at most
/// [`UNLOCK_TTL_MS`] (300 s). The host's first hints of an unlock carry
/// exactly 300 s; a hint signed later for a custodian promoted while the
/// unlock is open carries its own `created_at` and the unlock's `expires_at`
/// (Atem's reading, for Astation's agreement: so the relay's 120 s skew
/// bound at first receipt takes it, and its push schedule runs from when it
/// was signed).
fn unlock_window_ok(created_at: u64, expires_at: u64) -> bool {
    expires_at > created_at && expires_at - created_at <= UNLOCK_TTL_MS
}

/// What every unlock hint the host builds satisfies: a UUID v4
/// `unlock_id`, the window, times within 2^53−1.
fn unlock_check(key: &UnlockKey, created_at: u64, expires_at: u64) -> Result<()> {
    if !is_uuid_v4(&key.unlock_id) {
        return Err(Error::Malformed("unlock_id"));
    }
    if !unlock_window_ok(created_at, expires_at) || expires_at > crate::canonical::MAX_SAFE_INTEGER
    {
        return Err(Error::Malformed("an unlock hint's window"));
    }
    Ok(())
}

fn unlock_head(
    key: &UnlockKey,
    state: &str,
    created_at: u64,
    expires_at: u64,
) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(UNLOCK_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("state".into(), json!(state));
    o
}

#[allow(clippy::too_many_arguments)]
fn sign_unlock(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let mut o = unlock_head(key, "open", created_at, expires_at);
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open `unlock_requested` hint for the custodian
/// `device_id`, the request's hash sealed to its `enc_key` (with
/// `host_channel_key` behind `provider`). `expires_at` is the unlock's
/// (`created_at` + 300 s for its first hints).
#[allow(clippy::too_many_arguments)]
pub fn unlock_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &UnlockPlain,
) -> Result<SignedObject> {
    unlock_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = unlock_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_unlock(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `unlock_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn unlock_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &UnlockPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    unlock_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = unlock_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_unlock(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// The open hints of one unlock: one per custodian at `log`'s head
/// ([`crate::custody::custodians()`]: native managers in effect with a P-256
/// `auth_key`), by device id, each for exactly 300 s from `created_at`.
///
/// Call it once per unlock, never again: a second call signs each
/// custodian's identity again with another ephemeral, which the relay and
/// the clients refuse `duplicate` (the first stays), so its resends never
/// land. A host uses [`HostUnlock::open_hints`], which signs each custodian
/// once and the custodians promoted later on their own; this is the
/// one-shot builder (the vectors' and the tests').
pub fn unlock_hints(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    log: &Membership,
    key: &UnlockKey,
    created_at: u64,
    plain: &UnlockPlain,
) -> Result<Vec<SignedObject>> {
    let expires_at = created_at.saturating_add(UNLOCK_TTL_MS);
    custodians(log)
        .iter()
        .map(|c| {
            unlock_hint(
                provider,
                host_key,
                key,
                created_at,
                expires_at,
                &c.device_id,
                &c.enc_key,
                plain,
            )
        })
        .collect()
}

/// The host signs an unlock's resolved hint: its identity and window (the
/// first hints' `created_at` and `expires_at`), why it ended and when; no
/// recipient and no sealed part. It closes every custodian's prompt.
pub fn unlock_resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    reason: UnlockReason,
    resolved_at: u64,
) -> Result<SignedObject> {
    unlock_check(key, created_at, expires_at)?;
    if resolved_at > crate::canonical::MAX_SAFE_INTEGER {
        return Err(Error::Malformed("resolved_at"));
    }
    let mut o = unlock_head(key, "resolved", created_at, expires_at);
    o.insert("reason".into(), json!(reason.as_str()));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// An `unlock_requested` hint's own part: an open's custodian and seal, or a
/// resolved's reason and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockHintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: UnlockReason,
        resolved_at: u64,
    },
}

/// A verified `unlock_requested` hint. Its fields are private: only
/// [`UnlockHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockHint {
    pub(super) object: SignedObject,
    pub(super) key: UnlockKey,
    pub(super) created_at: u64,
    pub(super) expires_at: u64,
    pub(super) state: UnlockHintState,
}

/// The fields every unlock hint has; an open adds `recipient` and
/// `sealed_hash`, a resolved `reason` and `resolved_at`.
const UNLOCK_FIELDS: [&str; 11] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "unlock_id",
    "created_at",
    "expires_at",
    "state",
];

impl UnlockHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &UnlockKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &UnlockHintState {
        &self.state
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, an approval's or an
    /// alert's ids, a `reason` no unlock ends with, an `unlock_id` that isn't
    /// a lowercase UUID v4: `malformed`), signature by the host's newest
    /// key, binding, the window (`expires_at` after `created_at` by at most
    /// 300 s: `invalid_times`), skew (the verifier's rule; the relay's only
    /// for an open), staleness (`expires_at + 300 s`). The sealed part is
    /// checked by [`HintBook::offer_unlock`] after the duplicate check, and
    /// by [`UnlockHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<UnlockHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`UnlockHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, window, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<UnlockHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(UNLOCK_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        let open = match o.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => false,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        };
        let own: [&str; 2] = if open {
            ["recipient", "sealed_hash"]
        } else {
            ["reason", "resolved_at"]
        };
        if o.len() != UNLOCK_FIELDS.len() + own.len()
            || !o
                .keys()
                .all(|k| UNLOCK_FIELDS.contains(&k.as_str()) || own.contains(&k.as_str()))
        {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = UnlockKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if open {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            UnlockHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            UnlockHintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(UnlockReason::of_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?,
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        let identity = unlock_identity(&key, &state);
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        let identified = |r: Refusal| (r, Some(Box::new(identity.clone())));
        if !unlock_window_ok(created_at, expires_at) {
            return Err(identified(Refusal::InvalidTimes));
        }
        check_times(created_at, expires_at, now_ms, verifier, open).map_err(identified)?;
        Ok(UnlockHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (UnlockHintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (UnlockHintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        unlock_identity(&self.key, &self.state)
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`, and gets the request's
    /// hash. A hint for another device or another `enc_key` (its `enc_kid`),
    /// or a resolved hint, is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<UnlockPlain> {
        let UnlockHintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = unlock_seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        UnlockPlain::parse(&plain)
    }
}

fn unlock_identity(key: &UnlockKey, state: &UnlockHintState) -> Identity {
    match state {
        UnlockHintState::Open { device_id, .. } => Identity::UnlockOpen {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        UnlockHintState::Resolved { .. } => Identity::UnlockResolved { key: key.clone() },
    }
}

// ---------------------------------------------- the key_needed hint

/// The sealed plaintext of an open `key_needed` hint: `jcs({"kid", "need"})`
/// (e2e-encryption.md "K rotation v2 (#234)", "The `key_needed` push hint"):
/// the current kid and what the host needs for it ([`KeyNeed`]: `grant`, its
/// `K` isn't held; `state`, no state counts; `on`, its migration report is
/// ready). The custodian then asks `key_get` over the host's channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPlain {
    pub kid: String,
    pub need: KeyNeed,
}

impl KeyPlain {
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !crate::credentials::statements::kid_ok(&self.kid) {
            return Err(Error::Malformed("kid"));
        }
        Ok(Zeroizing::new(
            jcs(&json!({"kid": self.kid, "need": self.need.as_str()}))?.into_bytes(),
        ))
    }

    /// Exactly the canonical `{"kid", "need"}` (anything else refused).
    fn parse(plain: &[u8]) -> Result<KeyPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 2 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let parsed = KeyPlain {
            kid: o
                .get("kid")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("kid"))?
                .to_owned(),
            need: o
                .get("need")
                .and_then(Value::as_str)
                .and_then(KeyNeed::of_str)
                .ok_or(Error::Malformed("need"))?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// Why a need ended: the resolved hint's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyReason {
    /// What it asked for arrived (the key, a state, `on`).
    Applied,
    /// The kid or the need changed, the host was removed, the list froze.
    Ended,
}

impl KeyReason {
    pub const ALL: [KeyReason; 2] = [KeyReason::Applied, KeyReason::Ended];

    pub const fn as_str(self) -> &'static str {
        match self {
            KeyReason::Applied => "applied",
            KeyReason::Ended => "ended",
        }
    }

    /// Exactly one of the two.
    pub fn of_str(reason: &str) -> Option<KeyReason> {
        KeyReason::ALL.into_iter().find(|r| r.as_str() == reason)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "key_needed", need_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: the alert's and the unlock's
/// layout (11 fields) with this kind and the `need_id`, so no kind's sealed
/// part opens as another's.
pub fn key_seal_info(
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        KEY_KIND.as_bytes(),
        key.need_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// What every key hint the host builds satisfies: a UUID v4 `need_id`, a
/// window after `created_at` of at most 15 minutes, times within 2^53−1.
fn key_check(key: &KeyNeedKey, created_at: u64, expires_at: u64) -> Result<()> {
    if !is_uuid_v4(&key.need_id) {
        return Err(Error::Malformed("need_id"));
    }
    if expires_at <= created_at
        || expires_at - created_at > MAX_HINT_LIFETIME_MS
        || expires_at > crate::canonical::MAX_SAFE_INTEGER
    {
        return Err(Error::Malformed("a key hint's window"));
    }
    Ok(())
}

fn key_head(key: &KeyNeedKey, state: &str, created_at: u64, expires_at: u64) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(KEY_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("state".into(), json!(state));
    o
}

#[allow(clippy::too_many_arguments)]
fn sign_key(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let mut o = key_head(key, "open", created_at, expires_at);
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open `key_needed` hint for the custodian
/// `device_id`, the kid and the need sealed to its `enc_key` (with
/// `host_channel_key` behind `provider`). `expires_at` is the need's
/// episode's (`created_at` + 15 minutes for its first hints).
#[allow(clippy::too_many_arguments)]
pub fn key_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &KeyPlain,
) -> Result<SignedObject> {
    key_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = key_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_key(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `key_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn key_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &KeyPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    key_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = key_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_key(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// The open hints of one need's episode: one per custodian at `log`'s head
/// ([`crate::custody::custodians()`]), by device id, each for exactly 15
/// minutes from `created_at`. Call it once per episode (a second call signs
/// each custodian's identity again with another ephemeral, which the relay
/// and the clients refuse `duplicate`); a host uses
/// [`HostKeyNeed::open_hints`].
pub fn key_hints(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    log: &Membership,
    key: &KeyNeedKey,
    created_at: u64,
    plain: &KeyPlain,
) -> Result<Vec<SignedObject>> {
    let expires_at = created_at.saturating_add(MAX_HINT_LIFETIME_MS);
    custodians(log)
        .iter()
        .map(|c| {
            key_hint(
                provider,
                host_key,
                key,
                created_at,
                expires_at,
                &c.device_id,
                &c.enc_key,
                plain,
            )
        })
        .collect()
}

/// The host signs a need's resolved hint: its identity and window (the
/// episode's first `created_at` and its `expires_at`), why it ended and
/// when; no recipient and no sealed part. It closes every custodian's
/// prompt.
pub fn key_resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    reason: KeyReason,
    resolved_at: u64,
) -> Result<SignedObject> {
    key_check(key, created_at, expires_at)?;
    if resolved_at > crate::canonical::MAX_SAFE_INTEGER {
        return Err(Error::Malformed("resolved_at"));
    }
    let mut o = key_head(key, "resolved", created_at, expires_at);
    o.insert("reason".into(), json!(reason.as_str()));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// A `key_needed` hint's own part: an open's custodian and seal, or a
/// resolved's reason and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyHintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: KeyReason,
        resolved_at: u64,
    },
}

/// A verified `key_needed` hint. Its fields are private: only
/// [`KeyHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHint {
    pub(super) object: SignedObject,
    pub(super) key: KeyNeedKey,
    pub(super) created_at: u64,
    pub(super) expires_at: u64,
    pub(super) state: KeyHintState,
}

/// The fields every key hint has; an open adds `recipient` and
/// `sealed_hash`, a resolved `reason` and `resolved_at`.
const KEY_HINT_FIELDS: [&str; 11] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "need_id",
    "created_at",
    "expires_at",
    "state",
];

impl KeyHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &KeyNeedKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &KeyHintState {
        &self.state
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, another kind's ids, a
    /// `reason` no need ends with, a `need_id` that isn't a lowercase UUID
    /// v4: `malformed`), signature by the host's newest key, binding,
    /// `expires_at > created_at` and ≤ 15 min (`invalid_times`), skew (the
    /// verifier's rule; the relay's only for an open), staleness
    /// (`expires_at + 300 s`). The sealed part is checked by
    /// [`HintBook::offer_key`] after the duplicate check, and by
    /// [`KeyHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<KeyHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`KeyHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, times, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<KeyHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(KEY_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        let open = match o.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => false,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        };
        let own: [&str; 2] = if open {
            ["recipient", "sealed_hash"]
        } else {
            ["reason", "resolved_at"]
        };
        if o.len() != KEY_HINT_FIELDS.len() + own.len()
            || !o
                .keys()
                .all(|k| KEY_HINT_FIELDS.contains(&k.as_str()) || own.contains(&k.as_str()))
        {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = KeyNeedKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if open {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            KeyHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            KeyHintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(KeyReason::of_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?,
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        let identity = key_identity(&key, &state);
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, open)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(KeyHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (KeyHintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (KeyHintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        key_identity(&self.key, &self.state)
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`, and gets the kid and the
    /// need. A hint for another device or another `enc_key` (its `enc_kid`),
    /// or a resolved hint, is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<KeyPlain> {
        let KeyHintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = key_seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        KeyPlain::parse(&plain)
    }
}

fn key_identity(key: &KeyNeedKey, state: &KeyHintState) -> Identity {
    match state {
        KeyHintState::Open { device_id, .. } => Identity::KeyOpen {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        KeyHintState::Resolved { .. } => Identity::KeyResolved { key: key.clone() },
    }
}

// ------------------------------------------ the cred_requested hint

/// The sealed plaintext of an open `cred_requested` hint: the request
/// itself, as its `jcs`.
fn cred_request_plain(request: &CredRequest) -> Result<Zeroizing<Vec<u8>>> {
    request
        .check()
        .map_err(|_| Error::Malformed("an access request"))?;
    Ok(Zeroizing::new(jcs(&request.to_json())?.into_bytes()))
}

/// Exactly a canonical request (anything else refused).
fn read_cred_request(plain: &[u8]) -> Result<CredRequest> {
    let value = crate::canonical::parse_payload(plain)?;
    let request =
        CredRequest::from_json(&value).map_err(|_| Error::Malformed("an access request"))?;
    if *cred_request_plain(&request)? != plain {
        return Err(Error::Malformed("plaintext not canonical"));
    }
    Ok(request)
}

/// Why an access request ended: the resolved hint's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredRequestReason {
    /// A custodian approved it.
    Approved,
    /// A custodian denied it.
    Denied,
    /// Its session ended, or its 24 hours passed.
    Ended,
}

impl CredRequestReason {
    pub const ALL: [CredRequestReason; 3] = [
        CredRequestReason::Approved,
        CredRequestReason::Denied,
        CredRequestReason::Ended,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CredRequestReason::Approved => "approved",
            CredRequestReason::Denied => "denied",
            CredRequestReason::Ended => "ended",
        }
    }

    /// Exactly one of the three.
    pub fn of_str(reason: &str) -> Option<CredRequestReason> {
        CredRequestReason::ALL
            .into_iter()
            .find(|r| r.as_str() == reason)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "cred_requested", request_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: an unlock's layout (11 fields)
/// with this kind and the `request_id`, so no kind's sealed part opens as
/// another's.
pub fn cred_request_seal_info(
    key: &CredRequestKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        CRED_REQUEST_KIND.as_bytes(),
        key.request_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// The fields every `cred_requested` hint has, at the window that starts at
/// `created_at`: a UUID v4 `request_id`, times within 2^53−1.
fn cred_request_head(
    key: &CredRequestKey,
    state: &str,
    created_at: u64,
) -> Result<Map<String, Value>> {
    if !is_uuid_v4(&key.request_id) {
        return Err(Error::Malformed("request_id"));
    }
    let expires_at = created_at.saturating_add(MAX_HINT_LIFETIME_MS);
    if expires_at > crate::canonical::MAX_SAFE_INTEGER {
        return Err(Error::Malformed("created_at"));
    }
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(CRED_REQUEST_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("state".into(), json!(state));
    Ok(o)
}

/// One open hint, its seal made by `seal` from the custodian's key, the
/// `info` and the plaintext.
#[allow(clippy::too_many_arguments)]
fn sign_cred_request(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    created_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    request: &CredRequest,
    seal: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<Sealed>,
) -> Result<SignedObject> {
    if request.request_id != key.request_id {
        return Err(Error::Malformed("request_id"));
    }
    let mut o = cred_request_head(key, "open", created_at)?;
    let kid = enc_kid(enc_key)?;
    let expires_at = created_at + MAX_HINT_LIFETIME_MS;
    let info = cred_request_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = seal(recipient, &info, &cred_request_plain(request)?)?;
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open `cred_requested` hint for the custodian
/// `device_id`, the `request` that `key` names sealed to its `enc_key`
/// (with `host_channel_key` behind `provider`). Its window is exactly
/// 900,000 ms ([`MAX_HINT_LIFETIME_MS`]) from `created_at`, when it is
/// signed.
pub fn cred_request_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    created_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    request: &CredRequest,
) -> Result<SignedObject> {
    sign_cred_request(
        provider,
        host_key,
        key,
        created_at,
        device_id,
        enc_key,
        request,
        |recipient, info, plain| hpke::seal(recipient, info, b"", plain),
    )
}

/// `cred_request_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`
/// (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn cred_request_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    created_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    request: &CredRequest,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    sign_cred_request(
        provider,
        host_key,
        key,
        created_at,
        device_id,
        enc_key,
        request,
        |recipient, info, plain| hpke::seal_with_ikm(recipient, info, b"", plain, ikm_e),
    )
}

/// The host signs a request's resolved hint: its identity, why it ended and
/// when; no recipient and no sealed part. It closes every custodian's card.
/// Its window starts at `resolved_at`: the request may end hours after its
/// open hints did.
pub fn cred_request_resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    reason: CredRequestReason,
    resolved_at: u64,
) -> Result<SignedObject> {
    let mut o = cred_request_head(key, "resolved", resolved_at)?;
    o.insert("reason".into(), json!(reason.as_str()));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// A `cred_requested` hint's own part: an open's custodian and seal, or a
/// resolved's reason and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredRequestHintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: CredRequestReason,
        resolved_at: u64,
    },
}

/// A verified `cred_requested` hint. Its fields are private: only
/// [`CredRequestHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredRequestHint {
    pub(super) object: SignedObject,
    pub(super) key: CredRequestKey,
    pub(super) created_at: u64,
    pub(super) expires_at: u64,
    pub(super) state: CredRequestHintState,
}

/// The fields every `cred_requested` hint has; an open adds `recipient` and
/// `sealed_hash`, a resolved `reason` and `resolved_at`.
const CRED_REQUEST_FIELDS: [&str; 11] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "request_id",
    "created_at",
    "expires_at",
    "state",
];

impl CredRequestHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &CredRequestKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &CredRequestHintState {
        &self.state
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, another kind's ids, a
    /// `reason` no request ends with, a `request_id` that isn't a lowercase
    /// UUID v4: `malformed`), signature by the host's newest key, binding,
    /// `expires_at > created_at` and ≤ 15 min (`invalid_times`), skew (the
    /// verifier's rule; the relay's only for an open), staleness
    /// (`expires_at + 300 s`). The sealed part is checked by
    /// [`HintBook::offer_cred_request`] after the duplicate check, and by
    /// [`CredRequestHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<CredRequestHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`CredRequestHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, times, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<CredRequestHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(CRED_REQUEST_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        let open = match o.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => false,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        };
        let own: [&str; 2] = if open {
            ["recipient", "sealed_hash"]
        } else {
            ["reason", "resolved_at"]
        };
        if o.len() != CRED_REQUEST_FIELDS.len() + own.len()
            || !o
                .keys()
                .all(|k| CRED_REQUEST_FIELDS.contains(&k.as_str()) || own.contains(&k.as_str()))
        {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key =
            CredRequestKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if open {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            CredRequestHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            CredRequestHintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(CredRequestReason::of_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?,
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        let identity = cred_request_identity(&key, &state);
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, open)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(CredRequestHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (CredRequestHintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (CredRequestHintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        cred_request_identity(&self.key, &self.state)
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`, and gets the request.
    /// A hint for another device or another `enc_key` (its `enc_kid`), or a
    /// resolved hint, is refused before opening; a request with another
    /// `request_id` than the hint's, after it.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<CredRequest> {
        let CredRequestHintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info =
            cred_request_seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        let request = read_cred_request(&plain)?;
        if request.request_id != self.key.request_id {
            return Err(Error::Malformed("request_id"));
        }
        Ok(request)
    }
}

fn cred_request_identity(key: &CredRequestKey, state: &CredRequestHintState) -> Identity {
    match state {
        CredRequestHintState::Open { device_id, .. } => Identity::CredRequestOpen {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        CredRequestHintState::Resolved { .. } => Identity::CredRequestResolved { key: key.clone() },
    }
}

/// One unlock's push state on the host (e2e-encryption.md "Unlock custody
/// (#234)", "Unlock requests: the carrier"): its identity and window
/// (`created_at` + 300 s), the custodians it signed a hint for, and whether
/// it was resolved. A retry is a new unlock, with its own (agreed with
/// Astation, #234 7777373284 item 3).
///
/// - [`HostUnlock::open_hints`] signs one hint for each custodian at the
///   head it is given that it hasn't hinted yet: all of them at the start;
///   called again when the committed custodian set changes, the custodians
///   promoted since ("the host resends the hints when its custodian set
///   changes"), never twice to one (a second hint of one identity is
///   another ephemeral's bytes, which the relay refuses `duplicate`). The
///   first call's hints carry the unlock's `created_at`; a later call's carry
///   `now` and the unlock's `expires_at` (Atem's reading, for Astation's
///   agreement); nothing once it closed or its window passed.
/// - [`HostUnlock::close`] signs its resolved hint once (with the first
///   hints' window): at its own expiry (`expired`) or, through
///   [`close_unlocks`], when its run ends.
///
/// The sends and resends are [`Outbox::send_unlock_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostUnlock {
    pub key: UnlockKey,
    pub created_at: u64,
    pub expires_at: u64,
    hinted: BTreeSet<String>,
    opened: bool,
    closed: bool,
}

impl HostUnlock {
    /// The unlock `key` asked at `created_at`, open for 300 s. `Err` for an
    /// `unlock_id` that isn't a UUID v4 or a time beyond 2^53−1.
    pub fn new(key: UnlockKey, created_at: u64) -> Result<Self> {
        let expires_at = created_at.saturating_add(UNLOCK_TTL_MS);
        unlock_check(&key, created_at, expires_at)?;
        Ok(HostUnlock {
            key,
            created_at,
            expires_at,
            hinted: BTreeSet::new(),
            opened: false,
            closed: false,
        })
    }

    /// The open hints this call signs: one per custodian at `log`'s head not
    /// hinted yet, by device id (see the type's doc for their times).
    ///
    /// The first call must come, and its hints go out, within 120 s of the
    /// `created_at` given to [`HostUnlock::new`] ([`RELAY_SKEW_MS`]): the
    /// relay refuses an open hint first seen further from its `created_at`
    /// (`skew`, acknowledged, never sent again), so a host starts an
    /// unlock's hints only when its Station link can carry them at once, as
    /// for approvals (a debug build asserts the call's time).
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        plain: &UnlockPlain,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        let created_at = if self.opened {
            now.max(self.created_at)
        } else {
            debug_assert!(
                now.abs_diff(self.created_at) <= RELAY_SKEW_MS,
                "an unlock's first hints signed {} ms from its created_at",
                now.abs_diff(self.created_at)
            );
            self.created_at
        };
        if self.closed || created_at >= self.expires_at {
            return Ok(Vec::new());
        }
        let new: Vec<_> = custodians(log)
            .into_iter()
            .filter(|c| !self.hinted.contains(&c.device_id))
            .collect();
        let hints = new
            .iter()
            .map(|c| {
                unlock_hint(
                    provider,
                    host_key,
                    &self.key,
                    created_at,
                    self.expires_at,
                    &c.device_id,
                    &c.enc_key,
                    plain,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.opened = true;
        self.hinted.extend(new.into_iter().map(|c| c.device_id));
        Ok(hints)
    }

    /// The resolved hint, the first time (`None` once it was closed).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: UnlockReason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let object = unlock_resolved_hint(
            provider,
            host_key,
            &self.key,
            self.created_at,
            self.expires_at,
            reason,
            resolved_at,
        )?;
        self.closed = true;
        Ok(Some(object))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// A run ended (a grant or the owner's denial on any of its unlocks, or the
/// last one's expiry): the resolved hint of every one of its unlocks not
/// resolved yet, for `reason` ([`UnlockReason::of_end`]), so every
/// custodian's prompt closes, the retry's too (agreed with Astation, #234
/// 7777373284 item 3: "sign a resolved hint for both `unlock_id`s when
/// either ends"). An unlock that expired on its own before (resolved
/// `expired` then) isn't signed again.
pub fn close_unlocks(
    unlocks: &mut [HostUnlock],
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    reason: UnlockReason,
    resolved_at: u64,
) -> Result<Vec<SignedObject>> {
    let mut out = Vec::new();
    for unlock in unlocks {
        if let Some(object) = unlock.close(provider, host_key, reason, resolved_at)? {
            out.push(object);
        }
    }
    Ok(out)
}

/// One `key_needed` episode's push state on the host (e2e-encryption.md "K
/// rotation v2 (#234)", "The `key_needed` push hint"): its identity and
/// window (`created_at` + 15 minutes), the custodians it signed a hint for,
/// and whether it was resolved. While a need lasts the host starts a new
/// episode (a new `need_id`) as the previous window ends (Atem's reading
/// R-14, the runtime's schedule); a window ending is not resolved, a need
/// that ends is ([`HostKeyNeed::close`]).
///
/// - [`HostKeyNeed::open_hints`] signs one hint for each custodian at the
///   head it is given that it hasn't hinted yet: all of them at the start;
///   called again when the committed custodian set changes (a custodian
///   promoted while the need is open gets its own hint), never twice to
///   one. The first call's hints carry the episode's `created_at`; a later
///   call's carry `now` and the episode's `expires_at`; nothing once it
///   closed or its window passed.
/// - [`HostKeyNeed::close`] signs its resolved hint once (with the first
///   hints' window).
///
/// The sends and resends are [`Outbox::send_key_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostKeyNeed {
    pub key: KeyNeedKey,
    pub created_at: u64,
    pub expires_at: u64,
    hinted: BTreeSet<String>,
    opened: bool,
    closed: bool,
}

impl HostKeyNeed {
    /// The episode `key` started at `created_at`, open for 15 minutes.
    /// `Err` for a `need_id` that isn't a UUID v4 or a time beyond 2^53−1.
    pub fn new(key: KeyNeedKey, created_at: u64) -> Result<Self> {
        let expires_at = created_at.saturating_add(MAX_HINT_LIFETIME_MS);
        key_check(&key, created_at, expires_at)?;
        Ok(HostKeyNeed {
            key,
            created_at,
            expires_at,
            hinted: BTreeSet::new(),
            opened: false,
            closed: false,
        })
    }

    /// The open hints this call signs: one per custodian at `log`'s head not
    /// hinted yet, by device id (see the type's doc for their times).
    ///
    /// The first call must come, and its hints go out, within 120 s of the
    /// `created_at` given to [`HostKeyNeed::new`] ([`RELAY_SKEW_MS`]): the
    /// relay refuses an open hint first seen further from its `created_at`,
    /// so a host starts an episode only while its Station link carries relay
    /// messages (a debug build asserts the call's time).
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        plain: &KeyPlain,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        let created_at = if self.opened {
            now.max(self.created_at)
        } else {
            debug_assert!(
                now.abs_diff(self.created_at) <= RELAY_SKEW_MS,
                "a need's first hints signed {} ms from its created_at",
                now.abs_diff(self.created_at)
            );
            self.created_at
        };
        if self.closed || created_at >= self.expires_at {
            return Ok(Vec::new());
        }
        let new: Vec<_> = custodians(log)
            .into_iter()
            .filter(|c| !self.hinted.contains(&c.device_id))
            .collect();
        let hints = new
            .iter()
            .map(|c| {
                key_hint(
                    provider,
                    host_key,
                    &self.key,
                    created_at,
                    self.expires_at,
                    &c.device_id,
                    &c.enc_key,
                    plain,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.opened = true;
        self.hinted.extend(new.into_iter().map(|c| c.device_id));
        Ok(hints)
    }

    /// The resolved hint, the first time (`None` once it was closed).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: KeyReason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let object = key_resolved_hint(
            provider,
            host_key,
            &self.key,
            self.created_at,
            self.expires_at,
            reason,
            resolved_at,
        )?;
        self.closed = true;
        Ok(Some(object))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// One access request's push state on the host (designs/credentials.md
/// "Requests"): the request, the custodians it signed a hint for, and
/// whether it ended.
///
/// - [`HostCredRequest::open_hints`] signs one hint for each custodian at
///   the head it is given that it hasn't hinted yet: all of them at the
///   start; called again while the request is open, the custodians promoted
///   since, never twice to one (a second hint of one identity is another
///   ephemeral's bytes, which the relay refuses `duplicate`). Each hint's
///   window starts at the call's `now`; nothing once the request ended.
/// - [`HostCredRequest::close`] signs its resolved hint once: at the first
///   answer, at the end of its session or of its 24 hours.
///
/// The sends and resends are [`Outbox::send_cred_request_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostCredRequest {
    pub key: CredRequestKey,
    pub request: CredRequest,
    hinted: BTreeSet<String>,
    closed: bool,
}

impl HostCredRequest {
    /// The open `request` that `key` names. `Err` for a request outside its
    /// rules, or another `request_id` than the key's.
    pub fn new(key: CredRequestKey, request: CredRequest) -> Result<Self> {
        cred_request_plain(&request)?;
        if key.request_id != request.request_id {
            return Err(Error::Malformed("request_id"));
        }
        Ok(HostCredRequest {
            key,
            request,
            hinted: BTreeSet::new(),
            closed: false,
        })
    }

    /// The open hints this call signs: one per custodian at `log`'s head not
    /// hinted yet, by device id, signed at `now`. Its hints go out within
    /// 120 s of `now` ([`RELAY_SKEW_MS`]): the relay refuses an open hint
    /// first seen further from its `created_at`, so the host calls it when
    /// its Station link can carry them at once.
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        if self.closed || now >= self.request.expires_at {
            return Ok(Vec::new());
        }
        let new: Vec<_> = custodians(log)
            .into_iter()
            .filter(|c| !self.hinted.contains(&c.device_id))
            .collect();
        let hints = new
            .iter()
            .map(|c| {
                cred_request_hint(
                    provider,
                    host_key,
                    &self.key,
                    now,
                    &c.device_id,
                    &c.enc_key,
                    &self.request,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.hinted.extend(new.into_iter().map(|c| c.device_id));
        Ok(hints)
    }

    /// The resolved hint, the first time (`None` once it was closed).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: CredRequestReason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let object =
            cred_request_resolved_hint(provider, host_key, &self.key, reason, resolved_at)?;
        self.closed = true;
        Ok(Some(object))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}
