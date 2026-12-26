//! **Episodes**: the hints that ask every custodian at the host's committed
//! head for something until one answers or it ends. One form for three
//! kinds; [`Episode`] is what each has of its own:
//!
//! | `kind` | asks for | its id | open for | ends |
//! |---|---|---|---|---|
//! | `unlock_requested` | an answer to one unlock request | `unlock_id` | 300 s | `granted`, `denied`, `expired` |
//! | `key_needed` | a key, a state or `on` the host lacks | `need_id` | 15 minutes | `applied`, `ended` |
//! | `cred_requested` | access to a credential | `request_id` | 24 hours | `approved`, `denied`, `ended` |
//!
//! The host signs one **open** hint per custodian, what it asks sealed to
//! that custodian's `enc_key`, and one **resolved** hint when the episode
//! ends, which closes every custodian's prompt and dominates its opens. A
//! hint is a body of the approval hint's `type`, told apart by its `kind`:
//! every other verifier refuses it `malformed`, and its verifier every other
//! hint. The kind is in the seal's `info` too, so no kind's sealed part opens
//! as another's.
//!
//! - [`EpisodeHint`] is one verified hint: signing, the verifiers, opening;
//! - [`EpisodeBook`] keeps the accepted hints of one kind, a client's and the
//!   relay's;
//! - [`HostEpisode`] is the host's record of one episode.
//!
//! **A hint's window.** A hint lives at most 15 minutes
//! ([`MAX_HINT_LIFETIME_MS`]). In an episode no longer than that, every hint
//! ends with the episode: the first ones and the resolved one carry its whole
//! window, and one signed later, for a custodian promoted while it is open,
//! its own `created_at` (so the relay's skew bound takes it, and its pushes
//! run from when it was signed). In a longer one (a request's 24 hours) every
//! hint, the resolved one too, has its own 15 minutes from its signing.
//!
//! The designs: e2e-encryption.md "Unlock requests: the carrier" and "The
//! `key_needed` push hint", credentials.md "Requests".
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{
    Accepted, CLIENT_SKEW_MS, EpisodePushes, Identity, MAX_HINT_LIFETIME_MS, RELAY_SKEW_MS,
    Refusal, Reported, Verdict, Verifier, check_binding, check_times, open_recipient, u64_of,
};
use crate::SignedObject;
use crate::account_key::KeyNeed;
use crate::canonical::{MAX_SAFE_INTEGER, Numbers, jcs, parse_payload, parse_strict};
use crate::credentials::{CredRequest, REQUEST_LIFETIME_MS};
use crate::custody::custodians;
use crate::custody::unlock::{Ended, UNLOCK_TTL_MS};
use crate::domain;
use crate::encoding::{Hash32, ct_eq, enc, u64_field};
use crate::error::{Error, Result};
use crate::hpke::{self, Sealed};
use crate::keys::{PublicKey, enc_kid};
use crate::membership::Membership;
use crate::provider::{KeyId, KeyProvider};
use crate::session::wire::is_uuid_v4;
use crate::signed::SealedPart;

// ------------------------------------------------- the kinds of episode

/// The kinds of episode, as a hint's `kind` and an [`Identity`] name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EpisodeKind {
    Unlock,
    KeyNeed,
    CredRequest,
}

impl EpisodeKind {
    const ALL: [EpisodeKind; 3] = [
        EpisodeKind::Unlock,
        EpisodeKind::KeyNeed,
        EpisodeKind::CredRequest,
    ];

    /// A hint's `kind`, in its body, its ack and its seal's `info`.
    pub const fn as_str(self) -> &'static str {
        match self {
            EpisodeKind::Unlock => "unlock_requested",
            EpisodeKind::KeyNeed => "key_needed",
            EpisodeKind::CredRequest => "cred_requested",
        }
    }

    /// The episode's id is this field of a body and an ack.
    const fn id_field(self) -> &'static str {
        match self {
            EpisodeKind::Unlock => "unlock_id",
            EpisodeKind::KeyNeed => "need_id",
            EpisodeKind::CredRequest => "request_id",
        }
    }

    /// The kind a body's or an ack's `kind` names; none for another hint's.
    pub(super) fn of(kind: Option<&Value>) -> Option<EpisodeKind> {
        let kind = kind?.as_str()?;
        EpisodeKind::ALL.into_iter().find(|k| k.as_str() == kind)
    }
}

/// What one kind of episode has of its own. The type that implements it is
/// what the kind's open hints seal.
pub trait Episode: Clone {
    const KIND: EpisodeKind;
    /// How long an episode is open.
    const OPEN_MS: u64;
    /// Whether the relay pushes for it.
    const PUSHED: bool = true;
    /// Why an episode ended.
    type Reason: EndReason;

    /// The sealed bytes (canonical JSON), or why nothing is sealed.
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>>;

    /// What `plain` says; the caller checks that it is [`Episode::bytes`]
    /// again, so nothing else is in it.
    fn parse(plain: &[u8]) -> Result<Self>;

    /// Whether this is what the episode `id` asks, where it names one.
    fn is_of(&self, _id: &str) -> bool {
        true
    }
}

/// Why an episode ended: its resolved hint's `reason`.
pub trait EndReason: Debug + Copy + Eq + 'static {
    const ALL: &'static [Self];

    fn as_str(self) -> &'static str;

    /// Exactly one of them.
    fn of_str(reason: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.as_str() == reason)
    }
}

// ----------------------------------------------------- unlock_requested

/// An open `unlock_requested` hint seals `jcs({"request_hash": "<64 hex>"})`,
/// the SHA-256 of the `atem-unlock-request-v1` statement the host asks for.
/// The custodian checks the bytes `unlock_pending` hands it against it
/// ([`crate::session::unlock::UnlockPending::request_hash`]). A retry is a new
/// unlock with its own `unlock_id` (agreed with Astation, #234 7777373284
/// item 3), and when either ends the host resolves both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPlain {
    pub request_hash: Hash32,
}

pub type UnlockHint = EpisodeHint<UnlockPlain>;
pub type UnlockHintState = EpisodeState<UnlockPlain>;
pub type HostUnlock = HostEpisode<UnlockPlain>;

impl Episode for UnlockPlain {
    const KIND: EpisodeKind = EpisodeKind::Unlock;
    const OPEN_MS: u64 = UNLOCK_TTL_MS;
    type Reason = UnlockReason;

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let plain = jcs(&json!({"request_hash": self.request_hash.to_hex()}))?;
        Ok(Zeroizing::new(plain.into_bytes()))
    }

    fn parse(plain: &[u8]) -> Result<Self> {
        let value = parse_strict(plain, 4096, Numbers::IntegersOnly)?;
        let request_hash = value.get("request_hash").and_then(Value::as_str);
        Ok(UnlockPlain {
            request_hash: Hash32::from_hex(request_hash.ok_or(Error::Malformed("request_hash"))?)?,
        })
    }
}

/// Why an unlock ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnlockReason {
    /// A custodian's grant opened the host's key.
    Granted,
    /// The owner denied it (`owner_denied`, "Deny" or "Deny and revoke").
    Denied,
    /// Its 300 s passed.
    Expired,
}

impl EndReason for UnlockReason {
    const ALL: &'static [Self] = &[
        UnlockReason::Granted,
        UnlockReason::Denied,
        UnlockReason::Expired,
    ];

    fn as_str(self) -> &'static str {
        match self {
            UnlockReason::Granted => "granted",
            UnlockReason::Denied => "denied",
            UnlockReason::Expired => "expired",
        }
    }
}

impl UnlockReason {
    /// What ended a run ([`crate::custody::unlock::UnlockRun::ended`]) as the
    /// resolved hint names it.
    pub const fn of_end(ended: &Ended) -> UnlockReason {
        match ended {
            Ended::Granted { .. } => UnlockReason::Granted,
            Ended::OwnerDenied { .. } => UnlockReason::Denied,
            Ended::Expired => UnlockReason::Expired,
        }
    }
}

// ----------------------------------------------------------- key_needed

/// An open `key_needed` hint seals `jcs({"kid", "need"})`: the current kid
/// and what the host needs for it ([`KeyNeed`]: `grant`, its `K` isn't held;
/// `state`, no state counts; `on`, its migration report is ready). The
/// custodian answers over the host's channel (`key_get`, `key_put`,
/// [`crate::session::keys`]). While a need lasts the host starts the next
/// episode, with its own `need_id`, as the window ends; a window ending is
/// not resolved, a need that ends is.
///
/// It is **silent** (Astation, #234 7927553143): the Mac answers at once in
/// the background, a phone while Astation is in the foreground, so the relay
/// acknowledges and forwards it and pushes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPlain {
    pub kid: String,
    pub need: KeyNeed,
}

pub type KeyHint = EpisodeHint<KeyPlain>;
pub type KeyHintState = EpisodeState<KeyPlain>;
pub type HostKeyNeed = HostEpisode<KeyPlain>;

impl Episode for KeyPlain {
    const KIND: EpisodeKind = EpisodeKind::KeyNeed;
    const OPEN_MS: u64 = MAX_HINT_LIFETIME_MS;
    const PUSHED: bool = false;
    type Reason = KeyReason;

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !crate::credentials::statements::kid_ok(&self.kid) {
            return Err(Error::Malformed("kid"));
        }
        let plain = jcs(&json!({"kid": self.kid, "need": self.need.as_str()}))?;
        Ok(Zeroizing::new(plain.into_bytes()))
    }

    fn parse(plain: &[u8]) -> Result<Self> {
        let value = parse_strict(plain, 4096, Numbers::IntegersOnly)?;
        let text = |k: &'static str| value.get(k).and_then(Value::as_str);
        Ok(KeyPlain {
            kid: text("kid").ok_or(Error::Malformed("kid"))?.to_owned(),
            need: text("need")
                .and_then(KeyNeed::of_str)
                .ok_or(Error::Malformed("need"))?,
        })
    }
}

/// Why a need ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyReason {
    /// What it asked for arrived (the key, a state, `on`).
    Applied,
    /// The kid or the need changed, the host was removed, the list froze.
    Ended,
}

impl EndReason for KeyReason {
    const ALL: &'static [Self] = &[KeyReason::Applied, KeyReason::Ended];

    fn as_str(self) -> &'static str {
        match self {
            KeyReason::Applied => "applied",
            KeyReason::Ended => "ended",
        }
    }
}

// ------------------------------------------------------- cred_requested

pub type CredRequestHint = EpisodeHint<CredRequest>;
pub type CredRequestHintState = EpisodeState<CredRequest>;
pub type HostCredRequest = HostEpisode<CredRequest>;

/// An open `cred_requested` hint seals the request itself, as its `jcs`. The
/// request stays readable over the host's channel after the hint
/// ([`crate::session::creds`]).
impl Episode for CredRequest {
    const KIND: EpisodeKind = EpisodeKind::CredRequest;
    const OPEN_MS: u64 = REQUEST_LIFETIME_MS;
    type Reason = CredRequestReason;

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()
            .map_err(|_| Error::Malformed("an access request"))?;
        Ok(Zeroizing::new(jcs(&self.to_json())?.into_bytes()))
    }

    fn parse(plain: &[u8]) -> Result<Self> {
        CredRequest::from_json(&parse_payload(plain)?)
            .map_err(|_| Error::Malformed("an access request"))
    }

    fn is_of(&self, id: &str) -> bool {
        self.request_id == id
    }
}

/// Why an access request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredRequestReason {
    /// A custodian approved it.
    Approved,
    /// A custodian denied it.
    Denied,
    /// Its session ended, or its 24 hours passed.
    Ended,
}

impl EndReason for CredRequestReason {
    const ALL: &'static [Self] = &[
        CredRequestReason::Approved,
        CredRequestReason::Denied,
        CredRequestReason::Ended,
    ];

    fn as_str(self) -> &'static str {
        match self {
            CredRequestReason::Approved => "approved",
            CredRequestReason::Denied => "denied",
            CredRequestReason::Ended => "ended",
        }
    }
}

// ----------------------------------------------------------- one episode

/// One episode: its id within the host's account, genesis and trust
/// generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpisodeKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// A UUID v4: the `unlock_id`, `need_id` or `request_id`.
    pub id: String,
}

impl EpisodeKey {
    /// The episode `id` of host `host_id` (at `host_trust_gen`) of the
    /// account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, id: &str) -> Self {
        EpisodeKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            id: id.into(),
        }
    }

    pub(super) fn fields(&self, kind: EpisodeKind, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert(kind.id_field().into(), json!(self.id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    pub(super) fn read(kind: EpisodeKind, o: &Map<String, Value>) -> Result<EpisodeKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(EpisodeKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            id: Some(s(kind.id_field())?)
                .filter(|id| is_uuid_v4(id))
                .ok_or(Error::Malformed(kind.id_field()))?,
        })
    }
}

// ------------------------------------------------------------- the hint

/// A verified hint of an episode. Its fields are private: only
/// [`EpisodeHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpisodeHint<P: Episode> {
    object: SignedObject,
    key: EpisodeKey,
    created_at: u64,
    expires_at: u64,
    state: EpisodeState<P>,
}

/// A hint's own part: an open's custodian and seal, or a resolved's reason
/// and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpisodeState<P: Episode> {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: P::Reason,
        resolved_at: u64,
    },
}

impl<P: Episode> EpisodeHint<P> {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &EpisodeKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &EpisodeState<P> {
        &self.state
    }

    /// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
    /// u64(host_trust_gen), kind, the episode's id, u64(created_at),
    /// u64(expires_at), device_id, enc_kid])`: a task hint's layout.
    pub fn seal_info(
        key: &EpisodeKey,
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
            P::KIND.as_str().as_bytes(),
            key.id.as_bytes(),
            &u64_field(created_at),
            &u64_field(expires_at),
            device_id.as_bytes(),
            enc_kid.as_bytes(),
        ]))
    }

    /// The host signs one open hint for the custodian `device_id`, `plain`
    /// sealed to its `enc_key` (with `host_channel_key` behind `provider`).
    /// `Err` for what a verifier would refuse: an id that isn't a UUID v4, a
    /// window that is empty or longer than a hint's, a time beyond 2^53−1.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_open(
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        key: &EpisodeKey,
        created_at: u64,
        expires_at: u64,
        device_id: &str,
        enc_key: &PublicKey,
        plain: &P,
    ) -> Result<SignedObject> {
        Self::sign_sealed(
            provider,
            host_key,
            key,
            created_at,
            expires_at,
            device_id,
            enc_key,
            plain,
            |recipient, info, plain| hpke::seal(recipient, info, b"", plain),
        )
    }

    /// [`EpisodeHint::sign_open`] with the HPKE ephemeral
    /// `DeriveKeyPair(ikm_e)` (known-answer vectors only).
    #[cfg(feature = "test-vectors")]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_open_with_ikm(
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        key: &EpisodeKey,
        created_at: u64,
        expires_at: u64,
        device_id: &str,
        enc_key: &PublicKey,
        plain: &P,
        ikm_e: &[u8; 32],
    ) -> Result<SignedObject> {
        Self::sign_sealed(
            provider,
            host_key,
            key,
            created_at,
            expires_at,
            device_id,
            enc_key,
            plain,
            |recipient, info, plain| hpke::seal_with_ikm(recipient, info, b"", plain, ikm_e),
        )
    }

    /// One open hint, its seal made by `seal` from the custodian's key, the
    /// `info` and the plaintext.
    #[allow(clippy::too_many_arguments)]
    fn sign_sealed(
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        key: &EpisodeKey,
        created_at: u64,
        expires_at: u64,
        device_id: &str,
        enc_key: &PublicKey,
        plain: &P,
        seal: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<Sealed>,
    ) -> Result<SignedObject> {
        if !plain.is_of(&key.id) {
            return Err(Error::Malformed(P::KIND.id_field()));
        }
        let mut o = Self::head(key, "open", created_at, expires_at)?;
        let kid = enc_kid(enc_key)?;
        let info = Self::seal_info(key, created_at, expires_at, device_id, &kid)?;
        let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
        let sealed = seal(recipient, &info, &plain.bytes()?)?;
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

    /// The host signs an episode's resolved hint: why it ended and when; no
    /// recipient and no sealed part.
    pub fn sign_resolved(
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        key: &EpisodeKey,
        created_at: u64,
        expires_at: u64,
        reason: P::Reason,
        resolved_at: u64,
    ) -> Result<SignedObject> {
        let mut o = Self::head(key, "resolved", created_at, expires_at)?;
        if resolved_at > MAX_SAFE_INTEGER {
            return Err(Error::Malformed("resolved_at"));
        }
        o.insert("reason".into(), json!(reason.as_str()));
        o.insert("resolved_at".into(), json!(resolved_at));
        SignedObject::sign(provider, host_key, Value::Object(o))
    }

    /// The fields every hint has, checked as a verifier does.
    fn head(
        key: &EpisodeKey,
        state: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<Map<String, Value>> {
        if !is_uuid_v4(&key.id) {
            return Err(Error::Malformed(P::KIND.id_field()));
        }
        let longest = P::OPEN_MS.min(MAX_HINT_LIFETIME_MS);
        if expires_at <= created_at
            || expires_at - created_at > longest
            || expires_at > MAX_SAFE_INTEGER
        {
            return Err(Error::Malformed("a hint's window"));
        }
        let mut o = Map::new();
        o.insert("type".into(), json!("atem-push-hint"));
        o.insert("v".into(), json!(1));
        o.insert("kind".into(), json!(P::KIND.as_str()));
        key.fields(P::KIND, &mut o);
        o.insert("created_at".into(), json!(created_at));
        o.insert("expires_at".into(), json!(expires_at));
        o.insert("state".into(), json!(state));
        Ok(o)
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, another kind's ids, a
    /// `reason` no episode of the kind ends with, an id that isn't a
    /// lowercase UUID v4: `malformed`), signature by the host's newest key,
    /// binding, the window (`expires_at` after `created_at` by at most the
    /// episode's length and 15 minutes: `invalid_times`), skew (the
    /// verifier's rule; the relay's only for an open), staleness
    /// (`expires_at + 300 s`). The sealed part is checked by
    /// [`EpisodeBook::offer`] after the duplicate check, and by
    /// [`EpisodeHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<Self, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`EpisodeHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, window, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<Self, Reported> {
        let hint = Self::read(object).map_err(|r| (r, None))?;
        let identified = |r: Refusal| (r, Some(Box::new(hint.identity())));
        let key = &hint.key;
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
        .map_err(|(r, signed)| if signed { identified(r) } else { (r, None) })?;
        if hint.expires_at.saturating_sub(hint.created_at) > P::OPEN_MS {
            return Err(identified(Refusal::InvalidTimes));
        }
        let open = matches!(hint.state, EpisodeState::Open { .. });
        check_times(hint.created_at, hint.expires_at, now_ms, verifier, open)
            .map_err(identified)?;
        Ok(hint)
    }

    /// The body's exact fields; nothing of it is verified yet.
    fn read(object: &SignedObject) -> std::result::Result<Self, Refusal> {
        if object.body_type() != "atem-push-hint" {
            return Err(Refusal::Malformed("type"));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(Refusal::Malformed("body"))?;
        if EpisodeKind::of(o.get("kind")) != Some(P::KIND) {
            return Err(Refusal::Malformed("kind"));
        }
        let (open, own) = match o.get("state").and_then(Value::as_str) {
            Some("open") => (true, ["recipient", "sealed_hash"]),
            Some("resolved") => (false, ["reason", "resolved_at"]),
            _ => return Err(Refusal::Malformed("state")),
        };
        let fields = [
            "type",
            "v",
            "kind",
            "account_id",
            "genesis_hash",
            "host_id",
            "host_trust_gen",
            P::KIND.id_field(),
            "created_at",
            "expires_at",
            "state",
            own[0],
            own[1],
        ];
        if o.len() != fields.len() || !o.keys().all(|k| fields.contains(&k.as_str())) {
            return Err(Refusal::Malformed("fields"));
        }
        Ok(EpisodeHint {
            key: EpisodeKey::read(P::KIND, o).map_err(|_| Refusal::Malformed("identity"))?,
            created_at: u64_of(o, "created_at")?,
            expires_at: u64_of(o, "expires_at")?,
            state: if open {
                let (device_id, enc_kid, sealed_hash) = open_recipient(o)?;
                EpisodeState::Open {
                    device_id,
                    enc_kid,
                    sealed_hash,
                }
            } else {
                EpisodeState::Resolved {
                    reason: o
                        .get("reason")
                        .and_then(Value::as_str)
                        .and_then(P::Reason::of_str)
                        .ok_or(Refusal::Malformed("reason"))?,
                    resolved_at: u64_of(o, "resolved_at")?,
                }
            },
            object: object.clone(),
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (EpisodeState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (EpisodeState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        let (kind, key) = (P::KIND, self.key.clone());
        match &self.state {
            EpisodeState::Open { device_id, .. } => Identity::EpisodeOpen {
                kind,
                key,
                device_id: device_id.clone(),
            },
            EpisodeState::Resolved { .. } => Identity::EpisodeResolved { kind, key },
        }
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`. A hint for another device or
    /// another `enc_key` (its `enc_kid`), or a resolved hint, is refused
    /// before opening; a plaintext that isn't canonical, or names another
    /// episode, after it.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<P> {
        let EpisodeState::Open {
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
        if !ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = Self::seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        let parsed = P::parse(&plain)?;
        if *parsed.bytes()? != *plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        if !parsed.is_of(&self.key.id) {
            return Err(Error::Malformed(P::KIND.id_field()));
        }
        Ok(parsed)
    }
}

// ------------------------------------------------------------- the book

/// The accepted hints of one kind, open and resolved, by their identity.
#[derive(Debug, Clone)]
pub struct EpisodeBook<P: Episode> {
    hints: BTreeMap<Identity, EpisodeHint<P>>,
}

impl<P: Episode> Default for EpisodeBook<P> {
    fn default() -> Self {
        EpisodeBook {
            hints: BTreeMap::new(),
        }
    }
}

impl<P: Episode> EpisodeBook<P> {
    /// Offers a verified hint: a resolved hint dominates its episode's opens
    /// whatever order they arrive in; the same identity with other bytes is
    /// [`Refusal::Duplicate`] (the first stays); a new one must carry its
    /// sealed part if open, none if resolved ([`EpisodeHint::check_sealed`]).
    pub fn offer(&mut self, hint: EpisodeHint<P>) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        if matches!(hint.state, EpisodeState::Open { .. }) && self.is_resolved(&hint.key) {
            return Ok(Accepted::IgnoredAfterResolved);
        }
        if let Some(stored) = self.hints.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        self.hints.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted hint with exactly these bytes, if any.
    pub fn stored(&self, object: &SignedObject) -> Option<&EpisodeHint<P>> {
        self.hints.values().find(|h| h.object == *object)
    }

    /// Whether the episode's resolved hint was accepted.
    pub fn is_resolved(&self, key: &EpisodeKey) -> bool {
        self.hints.contains_key(&Identity::EpisodeResolved {
            kind: P::KIND,
            key: key.clone(),
        })
    }

    /// An episode goes with its last hint: once every one's
    /// `expires_at + 300 s` passed.
    pub(super) fn prune(&mut self, now_ms: u64) {
        let live: BTreeSet<EpisodeKey> = self
            .hints
            .values()
            .filter(|h| h.expires_at + CLIENT_SKEW_MS > now_ms)
            .map(|h| h.key.clone())
            .collect();
        self.hints.retain(|_, h| live.contains(&h.key));
    }

    /// A hint of this kind arrives at the relay: verified as the relay does
    /// ([`Verifier::Relay`]), offered to the book and, where the kind is
    /// pushed, scheduled in `episodes`. A resend of accepted bytes isn't
    /// verified again: the skew bound applies at first receipt only.
    pub(super) fn receive(
        &mut self,
        episodes: &mut BTreeMap<(EpisodeKind, EpisodeKey), EpisodePushes>,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match self.stored(object) {
            Some(stored) => stored.clone(),
            None => match EpisodeHint::verify_reporting(object, log, now, Verifier::Relay) {
                Ok(hint) => hint,
                Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
            },
        };
        let identity = Some(hint.identity());
        match self.offer(hint.clone()) {
            Err(r) => return (Verdict::Refused(r), identity),
            Ok(Accepted::Idempotent) => return (Verdict::Idempotent, identity),
            Ok(Accepted::IgnoredAfterResolved) => return (Verdict::IgnoredAfterResolved, identity),
            Ok(Accepted::Accepted) => {}
        }
        if P::PUSHED {
            let episode = episodes.entry((P::KIND, hint.key)).or_default();
            match hint.state {
                EpisodeState::Open { device_id, .. } => {
                    let times = (hint.created_at, hint.expires_at, now);
                    episode.recipients.insert(device_id, times);
                }
                EpisodeState::Resolved { .. } => episode.resolved = true,
            }
        }
        (Verdict::Accepted, identity)
    }
}

// --------------------------------------------------------- the host side

/// One episode's push state on the host: its identity, what it asks, when it
/// is open, the custodians it signed a hint for, and whether it ended. The
/// module's doc has the hints' windows; the sends and resends are
/// [`super::Outbox::send_episode_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostEpisode<P: Episode> {
    pub key: EpisodeKey,
    pub plain: P,
    pub created_at: u64,
    pub expires_at: u64,
    hinted: BTreeSet<String>,
    opened: bool,
    closed: bool,
}

impl<P: Episode> HostEpisode<P> {
    /// The episode `key` that asks `plain`, open for the kind's time from
    /// `created_at` (an access request's own). `Err` for what no hint of it
    /// could be signed for.
    pub fn new(key: EpisodeKey, plain: P, created_at: u64) -> Result<Self> {
        let expires_at = created_at.saturating_add(P::OPEN_MS);
        plain.bytes()?;
        if !is_uuid_v4(&key.id) || !plain.is_of(&key.id) {
            return Err(Error::Malformed(P::KIND.id_field()));
        }
        if expires_at > MAX_SAFE_INTEGER {
            return Err(Error::Malformed("created_at"));
        }
        Ok(HostEpisode {
            key,
            plain,
            created_at,
            expires_at,
            hinted: BTreeSet::new(),
            opened: false,
            closed: false,
        })
    }

    /// The open hints this call signs, by device id: one for each custodian
    /// at `log`'s head that has none yet, all of them at the start and, called
    /// again, those promoted since. Never two to one: a second hint of one
    /// identity is another ephemeral's bytes, which the relay refuses
    /// `duplicate`. Nothing once the episode closed or its time passed.
    ///
    /// The hints must go out within 120 s of their `created_at`
    /// ([`RELAY_SKEW_MS`]): the relay refuses an open hint first seen later
    /// (`skew`, acknowledged, never sent again). So the host calls it when its
    /// Station link can carry them at once, and first within 120 s of the
    /// episode's `created_at` where its hints carry that (a debug build
    /// asserts it).
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        let (created_at, expires_at) = match Self::own_window(now) {
            Some(own) => own,
            None if self.opened => (now.max(self.created_at), self.expires_at),
            None => {
                debug_assert!(
                    now.abs_diff(self.created_at) <= RELAY_SKEW_MS,
                    "an episode's first hints signed {} ms from its created_at",
                    now.abs_diff(self.created_at)
                );
                (self.created_at, self.expires_at)
            }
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
                EpisodeHint::sign_open(
                    provider,
                    host_key,
                    &self.key,
                    created_at,
                    expires_at,
                    &c.device_id,
                    &c.enc_key,
                    &self.plain,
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
        reason: P::Reason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let (created_at, expires_at) =
            Self::own_window(resolved_at).unwrap_or((self.created_at, self.expires_at));
        let object = EpisodeHint::<P>::sign_resolved(
            provider,
            host_key,
            &self.key,
            created_at,
            expires_at,
            reason,
            resolved_at,
        )?;
        self.closed = true;
        Ok(Some(object))
    }

    /// A hint's own window from `at`, where the episode is longer than a hint
    /// lives; none where its hints end with it.
    fn own_window(at: u64) -> Option<(u64, u64)> {
        (P::OPEN_MS > MAX_HINT_LIFETIME_MS).then(|| (at, at.saturating_add(MAX_HINT_LIFETIME_MS)))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}
