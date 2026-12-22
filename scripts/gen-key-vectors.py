#!/usr/bin/env python3
"""Generates, or checks, the K rotation v2 vectors (Atem #234).

The formats are designs/e2e-encryption.md "K rotation v2 (#234)": a
manager's `atem-account-state-v2` and `atem-grant-v2` (signed over their
fields by a current P-256 manager's `auth_key`, no `sign_gen`, no epoch),
the grant's HPKE seal to a host's device key under `atem-grant-info-v2`,
the host's judgement of each item at its committed head, the book of what
counts (the current kid is `kids[0]` of the newest `k_backup`; pending
items, at most 8 for 24 h; `on` over `enabling`; the kids an applied `on`
retires for good; what the host may seal and open), the `host.keys` ops' messages (`key_get`, `key_info`, `key_put`,
`key_put_result`) and the host's migration report (with the rows it left,
`remaining`). This script writes them
down a second time, from that text, with Python's standard library and the
`cryptography` package only (as scripts/check-r9-vectors.py,
scripts/gen-cred-vectors.py and scripts/gen-custody-vectors.py), and no code
of this repository:

- `enc`: a 4-byte big-endian length before every field, label first;
- RFC 8785 (JCS) for the device list's bodies, strict I-JSON (R9.1);
- Ed25519 (the recovery key, an Ed25519 manager) and P-256 ECDSA with
  SHA-256 (managers' `auth_key`s): the nonce of RFC 6979 §3.2 written here,
  the signature as 64-byte r||s with low S;
- RFC 9180 HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
  ChaCha20-Poly1305, written here from the RFC; a seal's ephemeral key is
  DeriveKeyPair(ikm_e) (RFC 9180 §7.1.3), what the `hpke` crate does with
  the first 32 bytes its RNG gives;
- HKDF-SHA256 with no salt and HMAC-SHA256 for the migration proof.

Before it writes anything it reproduces known answers other code computed:
the r9 test keys (r9-vectors-keys.json, host-b's host key among them), log
L's entry hashes and dev-mac's RFC 6979 signatures
(r9-vectors-membership-log.json), and a push hint's seal and Ed25519
signature (r9-vectors-push-hint.json). So its primitives are the ones the
shared core uses, and a mismatch is a format question, not a primitive one.
(The migration proof's HKDF and HMAC are `cryptography`'s own; no other
code's known answer for them is reproduced here.)

Every expectation is derived, not hand-typed: a device-list replay written
here (signatures, hash links, roles, hosts added and removed, three
k_backups, a recovery_add pending on the judge's clock and its veto) gives
each head's current kid, listed kids and custodians; the judgement, the book and the ops' readers are
written here from the design's text, in its order. The script refuses unless
each outcome is the one its case was built for.

Usage:
  python3 -I scripts/gen-key-vectors.py OUT.json          # write
  python3 -I scripts/gen-key-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/keys/keys-v1.json.
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "designs", "protocol", "fixtures")

# ------------------------------------------------------------ primitives


def enc(fields):
    out = bytearray()
    for field in fields:
        if isinstance(field, str):
            field = field.encode("utf-8")
        out += len(field).to_bytes(4, "big") + field
    return bytes(out)


def dec(data):
    fields = []
    while data:
        if len(data) < 4:
            raise ValueError("truncated")
        n = int.from_bytes(data[:4], "big")
        if len(data) < 4 + n:
            raise ValueError("truncated")
        fields.append(data[4 : 4 + n])
        data = data[4 + n :]
    return fields


def u64(n):
    return n.to_bytes(8, "big")


def sha256(data):
    return hashlib.sha256(data).digest()


def hmac256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64u_decode(text):
    """Base64url without padding, strictly (R9.1)."""
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u(raw) != text:
        raise ValueError("non-canonical base64url")
    return raw


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


MAX_SAFE = 2**53 - 1


def _jcs_string(text):
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(value):
    """RFC 8785 for objects, arrays, strings and integers (strict I-JSON)."""
    if value is None or isinstance(value, float):
        raise ValueError("not strict I-JSON")
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE:
            raise ValueError("integer out of range")
        return str(value)
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise ValueError("not in the canonical domain")


# Ed25519 (RFC 8032; the package's signatures are deterministic).


def ed_public(seed):
    return (
        ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def ed_sign(seed, message):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def ed_verify(public, signature, message):
    if len(signature) != 64 or len(public) != 32:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# P-256 ECDSA, RFC 6979 nonce (SHA-256), low S.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def p256_public(secret):
    key = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _x_of_k_g(k):
    return ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers().x


def p256_sign(secret, message):
    x = int.from_bytes(secret, "big")
    z = int.from_bytes(sha256(message), "big")
    h_oct = (z % P256_N).to_bytes(32, "big")
    x_oct = x.to_bytes(32, "big")
    v = b"\x01" * 32
    k_ = b"\x00" * 32
    k_ = hmac256(k_, v + b"\x00" + x_oct + h_oct)
    v = hmac256(k_, v)
    k_ = hmac256(k_, v + b"\x01" + x_oct + h_oct)
    v = hmac256(k_, v)
    while True:
        v = hmac256(k_, v)
        k = int.from_bytes(v, "big")
        if 1 <= k < P256_N:
            r = _x_of_k_g(k) % P256_N
            if r != 0:
                s = pow(k, -1, P256_N) * (z + r * x) % P256_N
                if s != 0:
                    if s > P256_N // 2:
                        s = P256_N - s
                    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        k_ = hmac256(k_, v + b"\x00")
        v = hmac256(k_, v)


def p256_verify(public, signature, message):
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (0 < r < P256_N) or not (0 < s <= P256_N // 2):
        return False
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def high_s(signature):
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_N - s).to_bytes(32, "big")


def x_public(secret):
    return (
        x25519.X25519PrivateKey.from_private_bytes(secret)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


_KEM_SUITE = b"KEM" + (0x0020).to_bytes(2, "big")
_SUITE = b"HPKE" + (0x0020).to_bytes(2, "big") + (0x0001).to_bytes(2, "big") + (0x0003).to_bytes(2, "big")


def _labeled_extract(salt, label, ikm, suite):
    return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()


def _labeled_expand(prk, label, info, length, suite):
    labeled = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=labeled).derive(prk)


def hpke_derive_key_pair(ikm):
    prk = _labeled_extract(b"", b"dkp_prk", ikm, _KEM_SUITE)
    secret = _labeled_expand(prk, b"sk", b"", 32, _KEM_SUITE)
    return secret, x_public(secret)


def _hpke_schedule(dh, enc_key, recipient_public, info):
    kem_context = enc_key + recipient_public
    eae_prk = _labeled_extract(b"", b"eae_prk", dh, _KEM_SUITE)
    shared = _labeled_expand(eae_prk, b"shared_secret", kem_context, 32, _KEM_SUITE)
    psk_id_hash = _labeled_extract(b"", b"psk_id_hash", b"", _SUITE)
    info_hash = _labeled_extract(b"", b"info_hash", info, _SUITE)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(shared, b"secret", b"", _SUITE)
    return (
        _labeled_expand(secret, b"key", context, 32, _SUITE),
        _labeled_expand(secret, b"base_nonce", context, 12, _SUITE),
    )


def hpke_seal(recipient_public, info, plaintext, ikm_e, aad=b""):
    secret_e, enc_key = hpke_derive_key_pair(ikm_e)
    dh = x25519.X25519PrivateKey.from_private_bytes(secret_e).exchange(
        x25519.X25519PublicKey.from_public_bytes(recipient_public)
    )
    key, nonce = _hpke_schedule(dh, enc_key, recipient_public, info)
    return enc_key, ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def hpke_open(secret, enc_key, ct, info, aad=b""):
    """None when the seal doesn't open (wrong key, info, AAD or bytes)."""
    try:
        recipient_public = x_public(secret)
        dh = x25519.X25519PrivateKey.from_private_bytes(secret).exchange(
            x25519.X25519PublicKey.from_public_bytes(enc_key)
        )
        key, nonce = _hpke_schedule(dh, enc_key, recipient_public, info)
        return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)
    except Exception:
        return None


def enc_kid(enc_pub):
    """R9.9's `enc_kid`: hex(SHA-256(enc(["atem-enc-kid-v1", enc_pub]))[0..8])."""
    return sha256(enc(["atem-enc-kid-v1", enc_pub]))[:8].hex()


def sealed_hash(enc_key, ct):
    return sha256(enc([enc_key, ct]))


def test_secret(label):
    """The r9 test keys: SHA-256(enc(["atem-r9-test-key", label]))."""
    return sha256(enc(["atem-r9-test-key", label]))


def fixed_ikm(name):
    """A vector seal's ikm_e (never reused, never outside a vector)."""
    return sha256(enc(["atem-key-test-ikm", name]))


def load(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)



def std_b64(raw):
    return base64.b64encode(raw).decode("ascii")


def std_b64_decode(text, max_len):
    """Standard base64 with canonical padding, at most max_len bytes decoded
    (refused by its text's length first)."""
    if not isinstance(text, str) or len(text) > (max_len + 2) // 3 * 4:
        raise ValueError("too long")
    if not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", text) or len(text) % 4:
        raise ValueError("not standard base64")
    raw = base64.b64decode(text, validate=True)
    if std_b64(raw) != text or len(raw) > max_len:
        raise ValueError("not canonical")
    return raw


# ------------------------------------------------------------ test keys

ACCOUNT = "acct-test-1"
HOST = "host-a"
KID1 = "b982533d"
KID2 = "7a3c9e10"
KID3 = "5d1f0c24"
T0 = 1793264000000
JUDGE_NOW = 1793264500000
DAY_MS = 86_400_000
MAX_STATEMENT = 1024
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
KID_RE = re.compile(r"[0-9a-f]{8}")
UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def keys():
    """Every key the vectors use: r9 test keys by their labels, the
    published recovery and service keys, and the new ones (dev-laptop,
    host-a's device key)."""
    published = load("r9-vectors-keys.json")["keys"]
    k = {}
    for name in ("dev-mac", "dev-phone", "dev-ipad", "dev-newmac", "dev-laptop"):
        k[name] = {"auth_alg": "p256", "auth_secret": test_secret(f"{name} auth"), "enc_secret": test_secret(f"{name} enc")}
    k["dev-desk"] = {"auth_alg": "ed25519", "auth_secret": test_secret("dev-desk auth"), "enc_secret": test_secret("dev-desk enc")}
    k["svc-discord"] = {"auth_alg": "ed25519", "auth_secret": bytes.fromhex(published["svc-discord"]["auth"]["secret_hex"])}
    for entry in k.values():
        entry["auth_pub"] = (p256_public if entry["auth_alg"] == "p256" else ed_public)(entry["auth_secret"])
        if "enc_secret" in entry:
            entry["enc_pub"] = x_public(entry["enc_secret"])
    for host in ("host-a", "host-b"):
        k[host] = {"host_secret": test_secret(f"{host} host_channel_key")}
        k[host]["host_pub"] = ed_public(k[host]["host_secret"])
    k["recovery"] = {"sign_seed": bytes.fromhex(published["recovery"]["sign_seed_hex"])}
    k["recovery"]["sign_pub"] = ed_public(k["recovery"]["sign_seed"])
    return k


KEYS = keys()
K = {KID1: test_secret("K-gen-2"), KID2: test_secret("K-gen-3"), KID3: test_secret("K-gen-4")}
K_LABELS = {KID1: "K-gen-2", KID2: "K-gen-3", KID3: "K-gen-4"}
DEVICE_SECRET = test_secret("host-a device")
DEVICE_PUB = x_public(DEVICE_SECRET)
OTHER_K = test_secret("K-other")  # other bytes under KID2: a conflict

# ---------------------------------------------- known answers (others' own)


def self_check():
    """Fails unless the primitives above give other code's known answers."""
    published = load("r9-vectors-keys.json")["keys"]
    for name in ("dev-mac", "dev-phone", "dev-ipad", "dev-newmac", "dev-desk"):
        assert KEYS[name]["auth_pub"].hex() == published[name]["auth"]["pub_hex"], f"{name} auth"
        assert KEYS[name]["enc_pub"].hex() == published[name]["enc"]["pub_hex"], f"{name} enc"
    assert KEYS["svc-discord"]["auth_pub"].hex() == published["svc-discord"]["auth"]["pub_hex"]
    assert KEYS["host-a"]["host_pub"].hex() == published["host-a"]["host_key"]["pub_hex"]
    assert KEYS["host-b"]["host_pub"].hex() == published["host-b"]["host_key"]["pub_hex"]
    assert KEYS["recovery"]["sign_pub"].hex() == published["recovery"]["sign_pub_hex"]
    assert K[KID2].hex() == published["K-gen-3"]["secret_hex"] and published["K-gen-3"]["kid"] == KID2

    log = load("r9-vectors-membership-log.json")
    for item in log["log"]:
        body = item["entry"]["body"]
        text = jcs(body)
        assert text == item["jcs"], f"{item['label']}: jcs"
        assert sha256(enc(["atem-membership-hash-v1", text])).hex() == item["entry_hash"], f"{item['label']}: hash"
        if body["signer"] == "dev-mac":
            sig = p256_sign(KEYS["dev-mac"]["auth_secret"], enc(["atem-membership-entry-v1", text]))
            assert b64u(sig) == item["entry"]["sig"], f"{item['label']}: RFC 6979 signature"
    genesis = log["log"][0]["entry"]["body"]
    assert b64u_decode(genesis["recovery_key"]["pub"]) == KEYS["recovery"]["sign_pub"], "the genesis kit"

    hints = load("r9-vectors-push-hint.json")
    hint, details = hints["open"][0], hints["open_details"][0]
    enc_key, ct = hpke_seal(
        KEYS["dev-phone"]["enc_pub"],
        bytes.fromhex(details["info_hex"]),
        details["plain_jcs"].encode("utf-8"),
        bytes.fromhex(details["ikmE_hex"]),
    )
    assert (enc_key.hex(), ct.hex()) == (details["enc_hex"], details["ct_hex"]), "push hint seal"
    signing_input = enc(["atem-push-hint-v1", jcs(hint["body"])])
    assert b64u(ed_sign(KEYS["host-a"]["host_secret"], signing_input)) == hint["sig"], "push hint signature"


# ------------------------------------------------------------ device list

ENTRY_LABEL = "atem-membership-entry-v1"
ENTRY_HASH = "atem-membership-hash-v1"


def key_json(alg, pub):
    return {"alg": alg, "pub": b64u(pub)}


def member_json(name, roles):
    k = KEYS[name]
    return {
        "auth_key": key_json(k["auth_alg"], k["auth_pub"]),
        "device_id": name,
        "enc_key": key_json("x25519", k["enc_pub"]),
        "kind": "native",
        "roles": sorted(roles),
    }


def k_backup_action(blob_version, kids, recovery_pub):
    return {
        "action": "k_backup",
        "k_backup": {
            "backup_hash": sha256(enc(["atem-key-vectors-backup", str(blob_version)])).hex(),
            "blob_version": blob_version,
            "kids": kids,
            "recovery_key": key_json("ed25519", recovery_pub),
        },
    }


def body_at(seq, prev, signer, action, genesis):
    body = {
        "account_id": ACCOUNT,
        "genesis_hash": genesis,
        "prev_hash": prev,
        "seq": seq,
        "signed_at": T0 + seq * 1000,
        "signer": signer,
        "type": "atem-membership-entry",
        "v": 1,
    }
    body.update(action)
    return body


def sign_entry(body, signer):
    text = jcs(body)
    message = enc([ENTRY_LABEL, text])
    if signer == "recovery":
        sig = ed_sign(KEYS["recovery"]["sign_seed"], message)
    else:
        sig = p256_sign(KEYS[signer]["auth_secret"], message)
    return {"body": body, "sig": b64u(sig)}, text, sha256(enc([ENTRY_HASH, text])).hex()


def chain():
    """Log L (E1-E6), then this file's own entries K7-K17."""
    log = load("r9-vectors-membership-log.json")
    entries = []
    for item in log["log"]:
        entries.append({"label": item["label"], "entry": item["entry"], "jcs": item["jcs"], "entry_hash": item["entry_hash"], "from": "r9-vectors-membership-log.json"})
    genesis = log["genesis_hash"]
    recovery_pub = KEYS["recovery"]["sign_pub"]
    steps = [
        ("K7", "an Ed25519 native manager (dev-desk): a manager, never a signer of K statements", "dev-mac",
         lambda prev: {"action": "add", "member": member_json("dev-desk", ["control", "manage", "view"])}),
        ("K8", "the account's first k_backup: kids [KID1], KID1 current", "dev-mac",
         lambda prev: k_backup_action(1, [KID1], recovery_pub)),
        ("K9", "dev-phone demoted to control and view: no longer a signer", "dev-mac",
         lambda prev: {"action": "set_roles", "device_id": "dev-phone", "roles": ["control", "view"]}),
        ("K10", "a P-256 manager added later, dev-laptop (absent before: signer_unknown, pending)", "dev-mac",
         lambda prev: {"action": "add", "member": member_json("dev-laptop", ["control", "manage", "view"])}),
        ("K11", "a rotation: k_backup kids [KID2, KID1], KID2 current", "dev-mac",
         lambda prev: k_backup_action(2, [KID2, KID1], recovery_pub)),
        ("K12", "dev-laptop removed: what it applied stays applied", "dev-mac",
         lambda prev: {"action": "remove", "device_id": "dev-laptop"}),
        ("K13", "recovery_add dev-newmac by the genesis kit: pending on the judge's clock (signer_not_manager, R-3)", "recovery",
         lambda prev: {"action": "recovery_add", "member": member_json("dev-newmac", ["control", "manage", "view"])}),
        ("K14", "dev-mac vetoes K13: dev-newmac cancelled", "dev-mac",
         lambda prev: {"action": "recovery_veto", "target": prev}),
        ("K15", "host-b added (generation 1)", "dev-mac",
         lambda prev: {"action": "add_host", "host": {"host_id": "host-b", "host_key": key_json("ed25519", KEYS["host-b"]["host_pub"]), "host_trust_gen": 1}}),
        ("K16", "host-b removed: a removed host, never a signer of K statements", "dev-mac",
         lambda prev: {"action": "remove_host", "host_id": "host-b"}),
        ("K17", "a second rotation: k_backup kids [KID3, KID2, KID1], KID3 current; KID1, retired by an applied on KID2, never opens again (R-9)", "dev-mac",
         lambda prev: k_backup_action(3, [KID3, KID2, KID1], recovery_pub)),
    ]
    prev = entries[-1]["entry_hash"]
    seq = len(entries)
    for label, note, signer, action in steps:
        seq += 1
        body = body_at(seq, prev, signer, action(prev), genesis)
        entry, text, entry_hash = sign_entry(body, signer)
        entries.append({"label": label, "note": note, "entry": entry, "jcs": text, "entry_hash": entry_hash})
        prev = entry_hash
    return genesis, entries


def frozen_sibling(entries, genesis, at):
    """A sibling of entry `at` (dev-mac removes svc-discord on the head before
    it, signed at T0 + 999): a fork that freezes the list at `at`."""
    prev = entries[at - 2]["entry_hash"]
    body = body_at(at, prev, "dev-mac", {"action": "remove", "device_id": "svc-discord"}, genesis)
    body["signed_at"] = T0 + 999
    entry, text, entry_hash = sign_entry(body, "dev-mac")
    return {"entry": entry, "jcs": text, "entry_hash": entry_hash}


class ListState:
    """A device list at one head, as a verifier derives it on the judge's
    clock (the parts K rotation v2 reads)."""

    def __init__(self):
        self.members = {}
        self.hosts = {}
        self.removed_hosts = set()
        self.kids = []
        self.seq = 0
        self.hash = None
        self.account = None
        self.recovery_pub = None
        self.frozen = False

    def head(self):
        return {"seq": self.seq, "hash": self.hash}

    def standing(self, device_id):
        m = self.members.get(device_id)
        if m is None:
            return "absent"
        if m["status"] != "active":
            return m["status"]
        if m["kind"] != "native":
            return "service"
        if "manage" not in m["roles"]:
            return "no_manage"
        if m["alg"] != "p256":
            return "not_p256"
        return "custodian"

    def custodians(self):
        return sorted(d for d in self.members if self.standing(d) == "custodian")

    def current_kid(self):
        return self.kids[0] if self.kids else None


def replay(genesis_hash, entries):
    """Verifies the chain (links, hashes, signers in effect, signatures) and
    returns the state at every head."""
    state = ListState()
    states = {}
    prev = "00" * 32
    for i, item in enumerate(entries):
        body = item["entry"]["body"]
        text = jcs(body)
        assert text == item["jcs"]
        h = sha256(enc([ENTRY_HASH, text])).hex()
        assert h == item["entry_hash"]
        assert body["seq"] == i + 1 and body["prev_hash"] == prev, "link"
        signer = body["signer"]
        message = enc([ENTRY_LABEL, text])
        sig = b64u_decode(item["entry"]["sig"])
        action = body["action"]
        if action == "genesis":
            assert h == genesis_hash
            state.account = body["account_id"]
            state.recovery_pub = b64u_decode(body["recovery_key"]["pub"])
            m = body["member"]
            assert p256_verify(b64u_decode(m["auth_key"]["pub"]), sig, message)
        elif signer == "recovery":
            assert action == "recovery_add" and ed_verify(state.recovery_pub, sig, message), "the kit's signature"
        else:
            s = state.members[signer]
            assert s["status"] == "active" and "manage" in s["roles"], "signer in effect"
            ok = p256_verify(s["pub"], sig, message) if s["alg"] == "p256" else ed_verify(s["pub"], sig, message)
            assert ok, f"{item['label']}: signature"
        if action in ("genesis", "add", "recovery_add"):
            m = body["member"]
            state.members[m["device_id"]] = {
                "kind": m["kind"],
                "alg": m["auth_key"]["alg"],
                "pub": b64u_decode(m["auth_key"]["pub"]),
                "enc": b64u_decode(m["enc_key"]["pub"]) if "enc_key" in m else None,
                "roles": set(m["roles"]),
                # A recovery_add is pending for 24 h from when this judge
                # first saw it: the judge's clock is within that.
                "status": "pending" if action == "recovery_add" else "active",
                "entry": h,
            }
        elif action == "remove":
            state.members[body["device_id"]]["status"] = "removed"
        elif action == "set_roles":
            state.members[body["device_id"]]["roles"] = set(body["roles"])
        elif action == "add_host":
            state.hosts[body["host"]["host_id"]] = body["host"]["host_trust_gen"]
        elif action == "remove_host":
            state.removed_hosts.add(body["host_id"])
            del state.hosts[body["host_id"]]
        elif action == "k_backup":
            assert b64u_decode(body["k_backup"]["recovery_key"]["pub"]) == state.recovery_pub
            state.kids = list(body["k_backup"]["kids"])
        elif action == "recovery_veto":
            target = [d for d, m in state.members.items() if m.get("entry") == body["target"]]
            assert len(target) == 1 and state.members[target[0]]["status"] == "pending"
            state.members[target[0]]["status"] = "cancelled"
        else:
            raise AssertionError(f"action {action} not modelled")
        state.seq = body["seq"]
        state.hash = h
        states[state.seq] = copy.deepcopy(state)
        prev = h
    return states


# ------------------------------------------------------------ statements

STATE_LABEL = "atem-account-state-v2"
GRANT_LABEL = "atem-grant-v2"
GRANT_INFO = "atem-grant-info-v2"
MODES = ("enabling", "on")


def state_bytes(account, signer, mode, kid):
    return enc([STATE_LABEL, account, signer, mode, kid])


def grant_info(account, device_id, device_pub, kid):
    return enc([GRANT_INFO, account, device_id, device_pub, kid])


def grant_bytes(account, signer, device_id, device_pub, kid, sh):
    return enc([GRANT_LABEL, account, signer, device_id, device_pub, kid, sh])


def sign_as(name, message):
    k = KEYS[name]
    return (p256_sign if k["auth_alg"] == "p256" else ed_sign)(k["auth_secret"], message)


def state_record(name, note, signer, mode, kid, account=ACCOUNT, key=None, statement=None, signature=None):
    statement = statement if statement is not None else state_bytes(account, signer, mode, kid)
    if signature is None:
        signature = sign_as(key or signer, statement) if (key or signer) in KEYS else b"\x00" * 64
    return {
        "name": name,
        "note": note,
        "signer": signer,
        "statement_hex": statement.hex(),
        "signature_hex": signature.hex(),
        "state_hash": sha256(statement).hex(),
        "wire": {"statement": std_b64(statement), "signature": std_b64(signature)},
    }


def grant_record(name, note, signer, kid, *, account=ACCOUNT, device_id=HOST, device_pub=DEVICE_PUB, plain=None,
                 seal_to=DEVICE_PUB, info=None, tamper=False, signature=None, statement=None):
    plain = K[kid] if plain is None else plain
    info = grant_info(account, device_id, device_pub, kid) if info is None else info
    ikm = fixed_ikm(name)
    enc_key, ct = hpke_seal(seal_to, info, plain, ikm)
    sh = sealed_hash(enc_key, ct)
    statement = grant_bytes(account, signer, device_id, device_pub, kid, sh) if statement is None else statement
    if signature is None:
        signature = sign_as(signer, statement) if signer in KEYS else b"\x00" * 64
    if tamper:
        ct = bytes([ct[0] ^ 1]) + ct[1:]
    wire = {
        "grant": {"statement": std_b64(statement), "signature": std_b64(signature)},
        "encapped_key": std_b64(enc_key),
        "ciphertext": std_b64(ct),
    }
    return {
        "name": name,
        "note": note,
        "signer": signer,
        "kid": kid,
        "ikm_label": name,
        "ikmE_hex": ikm.hex(),
        "info_hex": info.hex(),
        "statement_hex": statement.hex(),
        "signature_hex": signature.hex(),
        "encapped_key_hex": enc_key.hex(),
        "ciphertext_hex": ct.hex(),
        "sealed_hash": sha256(enc([enc_key, ct])).hex(),
        "wire": wire,
    }


def statements():
    s1 = state_record("S1", "dev-mac: enabling KID1", "dev-mac", "enabling", KID1)
    s2 = state_record("S2", "dev-mac: on KID1", "dev-mac", "on", KID1)
    s3 = state_record("S3", "dev-phone (a custodian at 8, demoted at 9): enabling KID1", "dev-phone", "enabling", KID1)
    s4 = state_record("S4", "dev-mac: enabling KID2", "dev-mac", "enabling", KID2)
    s5 = state_record("S5", "dev-mac: on KID2", "dev-mac", "on", KID2)
    s6 = state_record("S6", "dev-laptop (absent before 10, removed at 12): enabling KID2", "dev-laptop", "enabling", KID2)
    s7 = state_record("S7", "dev-desk, an Ed25519 manager (its own Ed25519 signature): on KID2", "dev-desk", "on", KID2)
    s8 = state_record("S8", "dev-newmac, the subject of the pending recovery_add (K13), cancelled at 14: on KID2", "dev-newmac", "on", KID2)
    sig5 = bytes.fromhex(s5["signature_hex"])
    s9 = state_record("S9", "S5 with its signature's high S", "dev-mac", "on", KID2, signature=high_s(sig5))
    s10 = state_record("S10", "dev-mac: enabling KID2 of another account", "dev-mac", "enabling", KID2, account="acct-test-2")
    v1 = enc(["atem-account-state-v1", ACCOUNT, (1).to_bytes(8, "big"), "on", KID2, (3).to_bytes(8, "big")])
    s11 = state_record("S11", "a v1 state (Astation's pinned key's statement): malformed", "dev-mac", None, None, statement=v1)
    s12 = state_record("S12", "dev-mac: on 00000000, a kid no k_backup lists", "dev-mac", "on", "00000000")
    s13 = state_record("S13", "dev-nobody, absent from every head (a signature of zeros): on KID2", "dev-nobody", "on", KID2)
    s14 = state_record("S14", "dev-mac's enabling KID2 signed by dev-phone's key", "dev-mac", "enabling", KID2, key="dev-phone")
    s15 = state_record("S15", "dev-ipad, removed at E6: on KID1", "dev-ipad", "on", KID1)
    s16 = state_record("S16", "svc-discord, a service (its Ed25519 key): on KID1", "svc-discord", "on", KID1)
    s17 = state_record("S17", "host-a, a host, named as the signer: on KID1", "host-a", "on", KID1, signature=b"\x01" * 64)
    s18 = state_record("S18", "the recovery key named as the signer: on KID1", "recovery", "on", KID1, signature=b"\x01" * 64)
    s19 = state_record("S19", "mode off (R-1): malformed", "dev-mac", "off", KID2)
    s20 = state_record("S20", "host-b (added at 15, removed at 16) named as the signer: on KID2", "host-b", "on", KID2, signature=b"\x01" * 64)
    s21 = state_record("S21", "dev-mac: enabling KID3", "dev-mac", "enabling", KID3)
    s22 = state_record("S22", "dev-mac: on KID3", "dev-mac", "on", KID3)
    pending = [
        state_record(f"P{i}", f"dev-mac: on {i + 1:08x}, unlisted (the bound of 8 pending items)", "dev-mac", "on", f"{i + 1:08x}")
        for i in range(9)
    ]
    return [s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, s16, s17, s18, s19, s20, s21, s22] + pending


def grants():
    g1 = grant_record("G1", "dev-mac grants KID1's K to host-a", "dev-mac", KID1)
    g2 = grant_record("G2", "dev-mac grants KID2's K to host-a", "dev-mac", KID2)
    g3 = grant_record("G3", "dev-laptop grants KID2's K to host-a", "dev-laptop", KID2)
    g4 = grant_record("G4", "a grant naming host-b", "dev-mac", KID2, device_id="host-b")
    g5 = grant_record("G5", "a grant naming another device key (dev-mac's enc_key)", "dev-mac", KID2,
                      device_pub=KEYS["dev-mac"]["enc_pub"], seal_to=KEYS["dev-mac"]["enc_pub"])
    g6 = grant_record("G6", "G2's seal changed after signing: sealed_hash isn't the seal's", "dev-mac", KID2, tamper=True)
    g7 = grant_record("G7", "a seal holding 31 bytes: signed and listed, but no key", "dev-mac", KID2, plain=b"\x05" * 31)
    g8 = grant_record("G8", "sealed to dev-phone's enc_key, the statement naming that seal", "dev-mac", KID2,
                      seal_to=KEYS["dev-phone"]["enc_pub"])
    g9 = grant_record("G9", "other bytes under KID2: a conflict once KID2 is held", "dev-mac", KID2, plain=OTHER_K)
    g10 = grant_record("G10", "dev-phone (a custodian at 8, demoted at 9) grants KID1", "dev-phone", KID1)
    g11 = grant_record("G11", "a grant of another account", "dev-mac", KID2, account="acct-test-2")
    g12 = grant_record("G12", "dev-desk, an Ed25519 manager, grants KID2", "dev-desk", KID2)
    g13 = grant_record("G13", "dev-nobody (a signature of zeros) grants KID2", "dev-nobody", KID2)
    g2_sig = bytes.fromhex(g2["signature_hex"])
    # G2 exactly (its statement and seal), its signature's S replaced by
    # n - S: the same signature in its high-S form.
    g14 = copy.deepcopy(g2)
    g14.update(name="G14", note="G2's statement and seal with its signature's high S")
    g14["signature_hex"] = high_s(g2_sig).hex()
    g14["wire"]["grant"]["signature"] = std_b64(high_s(g2_sig))
    v1 = enc(["atem-grant-v1", ACCOUNT, (1).to_bytes(8, "big"), "K", HOST, DEVICE_PUB, KID2, b"", b"\x00" * 32])
    g15 = grant_record("G15", "a v1 grant's statement: malformed", "dev-mac", KID2, statement=v1)
    g16 = grant_record("G16", "dev-mac grants KID3's K to host-a", "dev-mac", KID3)
    v1_info = enc(["atem-grant-info-v1", ACCOUNT, "K", HOST, DEVICE_PUB, KID2, b""])
    g17 = grant_record("G17", "KID2's K sealed to host-a's device key under v1's info (atem-grant-info-v1), the v2 statement naming that seal: the seal doesn't open under v2's info (R-2)", "dev-mac", KID2, info=v1_info)
    return [g1, g2, g3, g4, g5, g6, g7, g8, g9, g10, g11, g12, g13, g14, g15, g16, g17]


# ------------------------------------------------------------ the judgement


class Refusal(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


PENDING_CODES = ("signer_unknown", "kid_not_listed", "locked")


def parse_state(statement):
    if len(statement) > MAX_STATEMENT:
        raise Refusal("malformed")
    try:
        f = dec(statement)
    except ValueError:
        raise Refusal("malformed")
    if not f or f[0] != STATE_LABEL.encode() or len(f) != 5:
        raise Refusal("malformed")
    try:
        account, signer, mode, kid = (x.decode("utf-8") for x in f[1:])
    except UnicodeDecodeError:
        raise Refusal("malformed")
    if not account or not ID_RE.fullmatch(signer) or mode not in MODES or not KID_RE.fullmatch(kid):
        raise Refusal("malformed")
    return {"account": account, "signer": signer, "mode": mode, "kid": kid}


def parse_grant(statement):
    if len(statement) > MAX_STATEMENT:
        raise Refusal("malformed")
    try:
        f = dec(statement)
    except ValueError:
        raise Refusal("malformed")
    if not f or f[0] != GRANT_LABEL.encode() or len(f) != 7:
        raise Refusal("malformed")
    try:
        account, signer, device_id = (x.decode("utf-8") for x in f[1:4])
        kid = f[5].decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("malformed")
    if (not account or not ID_RE.fullmatch(signer) or not ID_RE.fullmatch(device_id)
            or len(f[4]) != 32 or not KID_RE.fullmatch(kid) or len(f[6]) != 32):
        raise Refusal("malformed")
    return {"account": account, "signer": signer, "device_id": device_id, "device_pub": f[4], "kid": kid, "sealed_hash": f[6]}


def signer_key(lst, signer):
    standing = lst.standing(signer)
    if standing == "custodian":
        return lst.members[signer]["pub"]
    if standing == "absent":
        if signer == "recovery" or signer in lst.hosts or signer in lst.removed_hosts:
            raise Refusal("signer_not_manager")
        raise Refusal("signer_unknown")
    if standing == "not_p256":
        raise Refusal("signer_not_p256")
    raise Refusal("signer_not_manager")


def check_signature(pub, statement, signature):
    if len(signature) != 64 or not p256_verify(pub, signature, statement):
        raise Refusal("bad_signature")


def check_state(lst, statement, signature):
    """Steps 1 to 5 of a state; the fields, or a Refusal."""
    s = parse_state(statement)
    pub = signer_key(lst, s["signer"])
    check_signature(pub, statement, signature)
    if s["account"] != lst.account:
        raise Refusal("mismatch")
    if s["kid"] not in lst.kids:
        raise Refusal("kid_not_listed")
    if s["kid"] != lst.kids[0]:
        raise Refusal("not_current_kid")
    return s


def check_grant(lst, wire):
    """Steps 1 to 5 of a grant at host-a; the fields, or a Refusal."""
    statement = std_b64_decode(wire["grant"]["statement"], MAX_STATEMENT)
    signature = std_b64_decode(wire["grant"]["signature"], MAX_STATEMENT)
    enc_key = std_b64_decode(wire["encapped_key"], MAX_STATEMENT)
    ct = std_b64_decode(wire["ciphertext"], MAX_STATEMENT)
    g = parse_grant(statement)
    pub = signer_key(lst, g["signer"])
    check_signature(pub, statement, signature)
    if (lst.account != ACCOUNT or g["account"] != ACCOUNT or g["device_id"] != HOST
            or g["device_pub"] != DEVICE_PUB or g["sealed_hash"] != sealed_hash(enc_key, ct)):
        raise Refusal("mismatch")
    if g["kid"] not in lst.kids:
        raise Refusal("kid_not_listed")
    g["info"] = grant_info(g["account"], g["device_id"], g["device_pub"], g["kid"])
    g["enc"], g["ct"] = enc_key, ct
    return g


def open_grant(g):
    """Step 7 with host-a's device key: the 32-byte K, or a Refusal."""
    plain = hpke_open(DEVICE_SECRET, g["enc"], g["ct"], g["info"])
    if plain is None or len(plain) != 32:
        raise Refusal("open_failed")
    return plain


def state_wire(rec):
    return bytes.fromhex(rec["statement_hex"]), bytes.fromhex(rec["signature_hex"])


# ------------------------------------------------------------ the book


MAX_DROPPED = 64


class Book:
    """The host's book, written here from "Pending items" and "What counts
    on the host", with the cred agent's held keys beside it."""

    def __init__(self, account=ACCOUNT):
        self.account = account
        self.applied = []  # (name, fields, state_hash)
        self.pending = []  # dicts: kind, name, rec, code, kept_at
        self.migration = None  # (kid, state_hash, report name)
        self.retired = set()  # kids an applied `on` retired: never open again
        self.dropped = []
        self.held = {}  # kid -> K (the agent's)

    def note_dropped(self, name):
        self.dropped.append(name)
        del self.dropped[:-MAX_DROPPED]

    def expire(self, now):
        kept = []
        for p in self.pending:
            if now < p["kept_at"] + DAY_MS:
                kept.append(p)
            else:
                self.note_dropped(p["name"])
        self.pending = kept

    def strongest(self, kid):
        modes = [a[1]["mode"] for a in self.applied if a[1]["kid"] == kid]
        return max(modes, key=MODES.index) if modes else None

    def counting(self, lst):
        if lst.account != self.account or not lst.kids:
            return None
        kid = lst.kids[0]
        mode = self.strongest(kid)
        if mode is None:
            return None
        return next(a for a in self.applied if a[1]["kid"] == kid and a[1]["mode"] == mode)

    def migration_served(self, lst):
        if self.migration is None:
            return None
        c = self.counting(lst)
        if c is None or c[1]["mode"] != "enabling" or c[1]["kid"] != self.migration[0] or c[2] != self.migration[1]:
            return None
        return self.migration

    def apply(self, lst, rec, fields):
        """Step 6 at the head `lst`: only the listed kids' states are kept;
        an `on` retires, for good, every kid listed after its own."""
        self.applied = [a for a in self.applied if a[1]["kid"] in lst.kids]
        self.pending = [p for p in self.pending if not (p["kind"] == "state" and p["rec"] == rec)]
        best = self.strongest(fields["kid"])
        if best is not None and MODES.index(best) >= MODES.index(fields["mode"]):
            return ("duplicate", None)
        if fields["mode"] == "on":
            if self.migration is not None and self.migration[0] == fields["kid"]:
                self.migration = None
            at = lst.kids.index(fields["kid"])
            self.retired |= set(lst.kids[at + 1:])
        self.applied.append((rec["name"], fields, rec["state_hash"]))
        return ("applied", None)

    def keep(self, kind, rec, code, now):
        for p in self.pending:
            if p["kind"] == kind and p["rec"] == rec:
                p["code"] = code
                return ("pending", code)
        self.pending.append({"kind": kind, "name": rec["name"], "rec": rec, "code": code, "kept_at": now})
        while len(self.pending) > 8:
            self.note_dropped(self.pending.pop(0)["name"])
        return ("pending", code)

    def offer_state(self, lst, rec, now):
        self.expire(now)
        if lst.account != self.account:
            return ("refused", "mismatch")
        statement, signature = state_wire(rec)
        try:
            fields = check_state(lst, statement, signature)
        except Refusal as r:
            if r.code in PENDING_CODES:
                return self.keep("state", rec, r.code, now)
            return ("refused", r.code)
        return self.apply(lst, rec, fields)

    def judge_grant(self, lst, rec, locked):
        if lst.account != self.account:
            return ("done", ("refused", "mismatch"))
        try:
            g = check_grant(lst, rec["wire"])
        except Refusal as r:
            return ("done", ("pending" if r.code in PENDING_CODES else "refused", r.code))
        if locked:
            return ("done", ("pending", "locked"))
        return ("open", g)

    def install(self, g):
        """Steps 7 and 8, the agent's."""
        try:
            key = open_grant(g)
        except Refusal as r:
            return ("refused", r.code)
        held = self.held.get(g["kid"])
        if held is None:
            self.held[g["kid"]] = key
            return ("applied", None)
        return ("duplicate", None) if held == key else ("refused", "key_conflict")

    def settle(self, rec, outcome):
        """A grant's install settled (durably): an identical grant kept
        pending goes."""
        if outcome[0] != "pending":
            self.pending = [p for p in self.pending if not (p["kind"] == "grant" and p["rec"] == rec)]

    def offer_grant(self, lst, rec, locked, now):
        self.expire(now)
        step, value = self.judge_grant(lst, rec, locked)
        if step == "open":
            outcome = self.install(value)
            self.settle(rec, outcome)
            return outcome
        if value[0] == "pending":
            return self.keep("grant", rec, value[1], now)
        return value

    def list_moved(self, lst, locked, now):
        out = {"states": [], "grants": [], "dropped": []}
        self.expire(now)
        if lst.account != self.account:
            out["dropped"], self.dropped = self.dropped, []
            return out
        self.applied = [a for a in self.applied if a[1]["kid"] in lst.kids]
        if self.migration_served(lst) is None:
            self.migration = None
        items, self.pending = self.pending, []
        for p in items:
            if p["kind"] == "state":
                statement, signature = state_wire(p["rec"])
                try:
                    fields = check_state(lst, statement, signature)
                except Refusal as r:
                    if r.code in PENDING_CODES:
                        self.pending.append(dict(p, code=r.code))
                    else:
                        out["states"].append([p["name"], "refused", r.code])
                    continue
                outcome, code = self.apply(lst, p["rec"], fields)
                out["states"].append([p["name"], outcome, code])
            else:
                step, value = self.judge_grant(lst, p["rec"], locked)
                if step == "open":
                    # Kept pending until its install settles it; here the
                    # install is at once, and always settles.
                    self.pending.append(p)
                    outcome, code = self.install(value)
                    self.settle(p["rec"], (outcome, code))
                    out["grants"].append([p["name"], outcome, code])
                elif value[0] == "pending":
                    self.pending.append(dict(p, code=value[1]))
                else:
                    out["grants"].append([p["name"], value[0], value[1]])
        out["dropped"], self.dropped = self.dropped, []
        return out

    def take_dropped(self):
        out, self.dropped = self.dropped, []
        return out

    def keep_migration(self, lst, report):
        c = self.counting(lst)
        if c is None or c[1]["mode"] != "enabling" or c[1]["kid"] != report["kid"] or c[2] != report["state_hash"]:
            return "mismatch"
        self.migration = (report["kid"], report["state_hash"], report["name"], report["remaining"])
        return "kept"

    def status(self, lst, locked, now):
        listed = list(lst.kids)
        current = listed[0] if listed else None
        retired = [k for k in listed if k in self.retired]
        c = self.counting(lst)
        state = c[1]["mode"] if c else None
        if locked:
            held, lacking = [], None
        else:
            held = [k for k in listed if k in self.held]
            lacking = current if current is not None and current not in self.held else None
        if locked or lst.frozen or current is None or current in retired:
            need = None
        elif lacking is not None:
            need = "grant"
        elif state is None:
            need = "state"
        elif self.migration_served(lst) is not None and self.migration_served(lst)[3] == 0:
            # `on` only for a report that left nothing: while rows are left
            # the Station refuses `on` (`migration_incomplete`).
            need = "on"
        else:
            need = None
        may_seal = (not locked) and state is not None and current is not None and current in held and current not in retired
        may_open = {k: (not locked) and k in held and k not in retired and (k == current or state != "on") for k in listed}
        return {
            "status": {
                "head": lst.head(),
                "current_kid": current,
                "listed": listed,
                "retired": retired,
                "state": state,
                "locked": locked,
                "held": held,
                "lacking": lacking,
                "need": need,
                "pending": sum(1 for p in self.pending if now < p["kept_at"] + DAY_MS),
            },
            "may_seal": may_seal,
            "may_open": may_open,
        }


# ------------------------------------------------------- migration report

MIGRATION_LABEL = "atem-migration-complete-v2"
MIGRATION_PROOF = b"atem-migration-proof-v1"
# The stores a report covers, as bits (memory 1, skills with their history 2,
# vault with its history 4): fixed. The rows it says are left (memory rows and
# skill versions under a project the host can't name) are the report's own
# `remaining`, 0 to 2^53-1, bound by the proof and taken as given.
MIGRATION_STORES = 1 | 2 | 4
MAX_REMAINING = 2 ** 53 - 1


def proof_input(account, device_id, kid, state_hash, remaining):
    return enc([MIGRATION_LABEL, account, device_id, kid, state_hash,
                MIGRATION_STORES.to_bytes(8, "big"), remaining.to_bytes(8, "big")])


def migration_proof(k, data):
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=MIGRATION_PROOF).derive(k)
    return hmac256(derived, data)


def report(name, kid, state_hash_hex, remaining=0, account=ACCOUNT, device_id=HOST):
    data = proof_input(account, device_id, kid, bytes.fromhex(state_hash_hex), remaining)
    return {
        "name": name,
        "kid": kid,
        "account": account,
        "device_id": device_id,
        "state_hash": state_hash_hex,
        "remaining": remaining,
        "proof_input_hex": data.hex(),
        "key_proof": migration_proof(K[kid], data).hex(),
    }


def verify_report(k, account, device_id, kid, state_hash_hex, r, remaining):
    """A custodian's check of a report carrying `remaining`: it answers the
    `enabling` it expects (`kid`, `state_hash`), and its proof is the one `k`
    gives for that `remaining`, taken as given."""
    if r["kid"] != kid or r["state_hash"] != state_hash_hex or not 0 <= remaining <= MAX_REMAINING:
        return False
    expected = migration_proof(k, proof_input(account, device_id, kid, bytes.fromhex(state_hash_hex), remaining))
    return hmac.compare_digest(expected.hex(), r["key_proof"])


def migration_wire(r):
    """A report as `key_info.migration` carries it."""
    return {"kid": r["kid"], "state_hash": r["state_hash"], "remaining": r["remaining"], "key_proof": r["key_proof"]}


# ------------------------------------------------------------ the ops

ID = "aaaaaaaa-0000-4000-8000-0000000000f1"
RE = "aaaaaaaa-0000-4000-8000-0000000000f2"
V5 = "6ba7b810-9dad-51d1-80b4-00c04fd430c8"


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def session(data):
    return {"type": "session", "data": data}


def uuid4_ok(v):
    return isinstance(v, str) and bool(UUID4_RE.fullmatch(v))


def kid_ok(v):
    return isinstance(v, str) and bool(KID_RE.fullmatch(v))


def strict_loads(text):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=pairs, parse_float=lambda _: (_ for _ in ()).throw(ValueError("float")))


def data_of(text, op, required, optional=()):
    """A session message's data with v 1, this op and exactly these keys."""
    root = strict_loads(text)
    if not isinstance(root, dict) or set(root) != {"type", "data"} or root["type"] != "session":
        raise ValueError("shape")
    d = root["data"]
    if not isinstance(d, dict) or d.get("v") != 1 or type(d.get("v")) is not int or d.get("op") != op:
        raise ValueError("shape")
    keys = set(d) - {"v", "op"}
    if not set(required) <= keys or not keys <= set(required) | set(optional):
        raise ValueError("fields")
    return d


def read_signed(v):
    if not isinstance(v, dict) or set(v) != {"statement", "signature"}:
        raise ValueError("signed")
    std_b64_decode(v["statement"], MAX_STATEMENT)
    std_b64_decode(v["signature"], MAX_STATEMENT)


def read_grant_wire(v):
    if not isinstance(v, dict) or set(v) != {"grant", "encapped_key", "ciphertext"}:
        raise ValueError("grant")
    read_signed(v["grant"])
    std_b64_decode(v["encapped_key"], MAX_STATEMENT)
    std_b64_decode(v["ciphertext"], MAX_STATEMENT)


def key_get_ok(text):
    d = data_of(text, "key_get", ["id"])
    if not uuid4_ok(d["id"]):
        raise ValueError("id")


def key_put_ok(text):
    d = data_of(text, "key_put", ["id", "grants"], ["state"])
    if not uuid4_ok(d["id"]):
        raise ValueError("id")
    if "state" in d:
        read_signed(d["state"])
    if not isinstance(d["grants"], list) or len(d["grants"]) > 8:
        raise ValueError("grants")
    for g in d["grants"]:
        read_grant_wire(g)
    if "state" not in d and not d["grants"]:
        raise ValueError("no item")


def service_text_ok(t):
    """1 to 256 bytes, nonblank, no Cc, Cf, Zl or Zp (enough for these
    vectors' texts: ASCII and a few code points)."""
    import unicodedata

    return (isinstance(t, str) and 1 <= len(t.encode("utf-8")) <= 256 and not t.isspace()
            and not any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in t))


def item_ok(v):
    if not isinstance(v, dict) or not set(v) <= {"outcome", "code", "detail"} or "outcome" not in v:
        raise ValueError("item")
    outcome, code = v["outcome"], v.get("code")
    wire_codes = ("malformed", "signer_unknown", "signer_not_p256", "signer_not_manager", "bad_signature",
                  "mismatch", "kid_not_listed", "not_current_kid", "locked", "open_failed", "key_conflict")
    if outcome in ("applied", "duplicate"):
        ok = "code" not in v  # absent, never null
    elif outcome == "pending":
        ok = code in PENDING_CODES
    elif outcome == "refused":
        ok = code in wire_codes and code not in PENDING_CODES
    else:
        ok = False
    if not ok or ("detail" in v and not service_text_ok(v["detail"])):
        raise ValueError("item")


def key_put_result_ok(text):
    d = data_of(text, "key_put_result", ["id", "re", "grants"], ["state"])
    if not uuid4_ok(d["id"]) or not uuid4_ok(d["re"]):
        raise ValueError("ids")
    if "state" in d:
        item_ok(d["state"])
    if not isinstance(d["grants"], list) or len(d["grants"]) > 8:
        raise ValueError("grants")
    for g in d["grants"]:
        item_ok(g)
    if "state" not in d and not d["grants"]:
        raise ValueError("no item")


KEY_INFO_FIELDS = ["id", "re", "device_id", "device_pub", "head", "current_kid", "locked", "held", "lacking",
                   "state", "need", "pending", "migration"]


def key_info_ok(text):
    """The key_info reader, its fields and their consistency, written here
    from the design's table."""
    d = data_of(text, "key_info", KEY_INFO_FIELDS)
    if not uuid4_ok(d["id"]) or not uuid4_ok(d["re"]):
        raise ValueError("ids")
    if not isinstance(d["device_id"], str) or not ID_RE.fullmatch(d["device_id"]):
        raise ValueError("device_id")
    if not isinstance(d["device_pub"], str) or len(d["device_pub"]) != 44 or len(std_b64_decode(d["device_pub"], 32)) != 32:
        raise ValueError("device_pub")
    head = d["head"]
    if (not isinstance(head, dict) or set(head) != {"seq", "hash"} or type(head["seq"]) is not int or head["seq"] < 1
            or not isinstance(head["hash"], str) or not re.fullmatch(r"[0-9a-f]{64}", head["hash"])):
        raise ValueError("head")
    current, lacking = d["current_kid"], d["lacking"]
    for k in (current, lacking):
        if k is not None and not kid_ok(k):
            raise ValueError("kid")
    if type(d["locked"]) is not bool:
        raise ValueError("locked")
    held = d["held"]
    if not isinstance(held, list) or len(held) > 8 or not all(kid_ok(k) for k in held) or len(set(held)) != len(held):
        raise ValueError("held")
    state = d["state"]
    if state is not None:
        if not isinstance(state, dict) or set(state) != {"kid", "mode"} or not kid_ok(state["kid"]) or state["mode"] not in MODES:
            raise ValueError("state")
    need = d["need"]
    if need is not None and need not in ("grant", "state", "on"):
        raise ValueError("need")
    if type(d["pending"]) is not int or not 0 <= d["pending"] <= 8:
        raise ValueError("pending")
    migration = d["migration"]
    if migration is not None:
        if (not isinstance(migration, dict) or set(migration) != {"kid", "state_hash", "remaining", "key_proof"}
                or not kid_ok(migration["kid"])
                or not re.fullmatch(r"[0-9a-f]{64}", str(migration["state_hash"]))
                or type(migration["remaining"]) is not int or not 0 <= migration["remaining"] <= MAX_REMAINING
                or not re.fullmatch(r"[0-9a-f]{64}", str(migration["key_proof"]))):
            raise ValueError("migration")
    if current is None:
        if held or lacking is not None or state is not None or need is not None or migration is not None:
            raise ValueError("no current kid")
        return
    if d["locked"] and (held or lacking is not None or need is not None):
        raise ValueError("locked")
    if lacking is not None and (lacking != current or lacking in held):
        raise ValueError("lacking")
    if not d["locked"] and lacking is None and current not in held:
        raise ValueError("lacking")
    if state is not None and state["kid"] != current:
        raise ValueError("state")
    if migration is not None and (state is None or state["mode"] != "enabling" or state["kid"] != migration["kid"]):
        raise ValueError("migration")
    if need == "grant" and lacking is None:
        raise ValueError("need")
    if need == "state" and (lacking is not None or state is not None):
        raise ValueError("need")
    if need == "on" and (lacking is not None or migration is None or migration["remaining"] != 0):
        raise ValueError("need")


def valid(reader, text):
    try:
        reader(text)
        return True
    except (ValueError, KeyError, TypeError):
        return False


def key_info_message(re_, status, migration):
    st = status["status"]
    return session({
        "v": 1, "op": "key_info", "id": ID, "re": re_,
        "device_id": HOST,
        "device_pub": std_b64(DEVICE_PUB),
        "head": st["head"],
        "current_kid": st["current_kid"],
        "locked": st["locked"],
        "held": st["held"],
        "lacking": st["lacking"],
        "state": {"kid": st["current_kid"], "mode": st["state"]} if st["state"] else None,
        "need": st["need"],
        "pending": st["pending"],
        "migration": migration,
    })


def edited(message, f):
    m = copy.deepcopy(message)
    f(m)
    return m


def ops_cases(name, reader, valid_messages, invalid_messages, invalid_texts=()):
    cases = []
    for n, m in valid_messages:
        text = compact(m)
        assert valid(reader, text), f"{name} {n}: valid"
        cases.append({"name": n, "text": text, "valid": True})
    for n, m in invalid_messages:
        text = compact(m)
        assert not valid(reader, text), f"{name} {n}: refused"
        cases.append({"name": n, "text": text, "valid": False})
    for n, text in invalid_texts:
        assert not valid(reader, text), f"{name} {n}: refused"
        cases.append({"name": n, "text": text, "valid": False})
    return cases


def drop(key):
    def f(m):
        del m["data"][key]

    return f


def setter(path, value):
    def f(m):
        at = m
        for k in path[:-1]:
            at = at[k]
        at[path[-1]] = value

    return f


# ------------------------------------------------------------ the vectors

HEADS = [7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, "frozen-11"]


def judge(lst, rec, kind):
    try:
        if kind == "state":
            statement, signature = state_wire(rec)
            check_state(lst, statement, signature)
            return {"outcome": "ok", "code": None}
        g = check_grant(lst, rec["wire"])
    except Refusal as r:
        return {"outcome": "pending" if r.code in PENDING_CODES else "refused", "code": r.code}
    try:
        open_grant(g)
        opened = g["kid"]
    except Refusal:
        opened = "open_failed"
    return {"outcome": "ok", "code": None, "opened": opened}


def book_steps(lists, by_name, reports, steps):
    book = Book()
    out = []
    for step in steps:
        step = dict(step)
        op = step["op"]
        lst = lists[step["head"]]
        now = step.setdefault("now", JUDGE_NOW)
        locked = step.setdefault("locked", False)
        if op == "offer_state":
            outcome, code = book.offer_state(lst, by_name[step["item"]], now)
            expect = {"outcome": outcome, "code": code}
        elif op == "offer_grant":
            outcome, code = book.offer_grant(lst, by_name[step["item"]], locked, now)
            expect = {"outcome": outcome, "code": code}
        elif op == "list_moved":
            r = book.list_moved(lst, locked, now)
            expect = {"states": sorted(r["states"]), "grants": sorted(r["grants"]), "dropped": r["dropped"]}
        elif op == "take_dropped":
            expect = {"dropped": book.take_dropped()}
        elif op == "keep_migration":
            expect = {"result": book.keep_migration(lst, reports[step["report"]])}
        elif op == "status":
            expect = book.status(lst, locked, now)
        else:
            raise AssertionError(op)
        step["expect"] = expect
        out.append(step)
    return out, book


def build():
    self_check()
    genesis, entries = chain()
    states = replay(genesis, entries)
    sibling = frozen_sibling(entries, genesis, 11)
    assert sibling["entry_hash"] != entries[10]["entry_hash"], "a sibling, not the entry"
    frozen = copy.deepcopy(states[11])
    frozen.frozen = True
    lists = dict(states)
    lists["frozen-11"] = frozen

    heads = []
    for seq in range(6, 18):
        lst = states[seq]
        heads.append({"seq": seq, "hash": lst.hash, "current_kid": lst.current_kid(), "listed": lst.kids, "custodians": lst.custodians()})
    assert states[11].custodians() == ["dev-laptop", "dev-mac"]
    assert states[13].standing("dev-newmac") == "pending" and states[14].standing("dev-newmac") == "cancelled"
    assert "host-b" in states[15].hosts and "host-b" in states[16].removed_hosts
    assert states[17].kids == [KID3, KID2, KID1]

    stmts = statements()
    grs = grants()
    by_name = {r["name"]: r for r in stmts + grs}

    judgements = []
    for head in HEADS:
        lst = lists[head]
        for rec in stmts:
            if rec["name"].startswith("P"):
                continue
            judgements.append(dict({"item": rec["name"], "kind": "state", "head": head}, **judge(lst, rec, "state")))
        for rec in grs:
            judgements.append(dict({"item": rec["name"], "kind": "grant", "head": head}, **judge(lst, rec, "grant")))
    verdict = {(j["item"], j["head"]): (j["outcome"], j["code"], j.get("opened")) for j in judgements}
    # Each case is the one it was built for.
    expect = {
        ("S1", 7): ("pending", "kid_not_listed", None), ("S1", 8): ("ok", None, None), ("S1", 11): ("refused", "not_current_kid", None),
        ("S3", 8): ("ok", None, None), ("S3", 9): ("refused", "signer_not_manager", None),
        ("S6", 9): ("pending", "signer_unknown", None), ("S6", 10): ("pending", "kid_not_listed", None),
        ("S6", 11): ("ok", None, None), ("S6", 12): ("refused", "signer_not_manager", None),
        ("S6", "frozen-11"): ("ok", None, None),
        ("S7", 11): ("refused", "signer_not_p256", None), ("S8", 13): ("refused", "signer_not_manager", None),
        ("S8", 14): ("refused", "signer_not_manager", None), ("S8", 12): ("pending", "signer_unknown", None),
        ("S9", 11): ("refused", "bad_signature", None), ("S10", 11): ("refused", "mismatch", None),
        ("S11", 11): ("refused", "malformed", None), ("S12", 11): ("pending", "kid_not_listed", None),
        ("S13", 11): ("pending", "signer_unknown", None), ("S14", 11): ("refused", "bad_signature", None),
        ("S15", 11): ("refused", "signer_not_manager", None), ("S16", 11): ("refused", "signer_not_manager", None),
        ("S17", 11): ("refused", "signer_not_manager", None), ("S18", 11): ("refused", "signer_not_manager", None),
        ("S19", 11): ("refused", "malformed", None),
        ("G1", 7): ("pending", "kid_not_listed", None), ("G1", 8): ("ok", None, KID1), ("G1", 11): ("ok", None, KID1),
        ("G2", 10): ("pending", "kid_not_listed", None), ("G2", 11): ("ok", None, KID2),
        ("G3", 9): ("pending", "signer_unknown", None), ("G3", 12): ("refused", "signer_not_manager", None),
        ("G4", 11): ("refused", "mismatch", None), ("G5", 11): ("refused", "mismatch", None),
        ("G6", 11): ("refused", "mismatch", None), ("G7", 11): ("ok", None, "open_failed"),
        ("G8", 11): ("ok", None, "open_failed"), ("G9", 11): ("ok", None, KID2),
        ("G10", 8): ("ok", None, KID1), ("G10", 9): ("refused", "signer_not_manager", None),
        ("G11", 11): ("refused", "mismatch", None), ("G12", 11): ("refused", "signer_not_p256", None),
        ("G13", 11): ("pending", "signer_unknown", None), ("G14", 11): ("refused", "bad_signature", None),
        ("G15", 11): ("refused", "malformed", None),
        ("S20", 14): ("pending", "signer_unknown", None), ("S20", 15): ("refused", "signer_not_manager", None),
        ("S20", 16): ("refused", "signer_not_manager", None),
        ("S21", 16): ("pending", "kid_not_listed", None), ("S21", 17): ("ok", None, None),
        ("S5", 17): ("refused", "not_current_kid", None),
        ("G1", 17): ("ok", None, KID1),
        ("G16", 16): ("pending", "kid_not_listed", None), ("G16", 17): ("ok", None, KID3),
        ("G17", 11): ("ok", None, "open_failed"),
    }
    for key, want in expect.items():
        assert verdict[key] == want, f"{key}: {verdict[key]} != {want}"

    s4 = by_name["S4"]
    r1 = report("R1", KID2, s4["state_hash"])
    r2 = report("R2", KID1, by_name["S1"]["state_hash"])
    # A pass that left 37 rows under projects the host can't name.
    r3 = report("R3", KID2, s4["state_hash"], remaining=37)
    reports = {"R1": r1, "R2": r2, "R3": r3}
    report_checks = []
    s1_hash, s4_hash = by_name["S1"]["state_hash"], s4["state_hash"]
    # Each check presents the report with `remaining` (its own, or edited
    # under the same proof).
    for name, remaining, k_kid, account, device_id, kid, state_hash_hex, want in [
        ("R1", 0, KID2, ACCOUNT, HOST, KID2, s4_hash, True),
        ("R1", 0, KID1, ACCOUNT, HOST, KID2, s4_hash, False),
        ("R1", 0, KID2, ACCOUNT, "host-b", KID2, s4_hash, False),
        ("R1", 0, KID2, "acct-test-2", HOST, KID2, s4_hash, False),
        ("R1", 0, KID2, ACCOUNT, HOST, KID2, s1_hash, False),
        ("R1", 0, KID2, ACCOUNT, HOST, KID1, s4_hash, False),
        ("R1", 1, KID2, ACCOUNT, HOST, KID2, s4_hash, False),
        ("R2", 0, KID1, ACCOUNT, HOST, KID1, s1_hash, True),
        ("R2", 0, KID1, ACCOUNT, HOST, KID2, s4_hash, False),
        ("R3", 37, KID2, ACCOUNT, HOST, KID2, s4_hash, True),
        ("R3", 0, KID2, ACCOUNT, HOST, KID2, s4_hash, False),
        ("R3", 36, KID2, ACCOUNT, HOST, KID2, s4_hash, False),
        ("R3", 37, KID1, ACCOUNT, HOST, KID2, s4_hash, False),
    ]:
        got = verify_report(K[k_kid], account, device_id, kid, state_hash_hex, reports[name], remaining)
        assert got == want, (name, remaining, k_kid)
        report_checks.append({"report": name, "remaining": remaining, "k_kid": k_kid, "account": account,
                              "device_id": device_id, "kid": kid, "state_hash": state_hash_hex, "verified": got})

    books = []
    for name, note, steps in [
        ("first-key", "the account's first key at head 8: a grant, then enabling and on; duplicates whoever signed them", [
            {"op": "status", "head": 8},
            {"op": "offer_grant", "head": 8, "item": "G1"},
            {"op": "status", "head": 8},
            {"op": "offer_state", "head": 8, "item": "S1"},
            {"op": "status", "head": 8},
            {"op": "offer_state", "head": 8, "item": "S2"},
            {"op": "offer_state", "head": 8, "item": "S1"},
            {"op": "offer_state", "head": 8, "item": "S3"},
            {"op": "offer_grant", "head": 8, "item": "G1"},
            {"op": "status", "head": 8},
        ]),
        ("rotation", "a rotation to KID2 at head 11: the old state stops counting; a grant, enabling, the migration report, on; a conflicting key", [
            {"op": "offer_grant", "head": 8, "item": "G1"},
            {"op": "offer_state", "head": 8, "item": "S2"},
            {"op": "list_moved", "head": 11},
            {"op": "status", "head": 11},
            {"op": "offer_grant", "head": 11, "item": "G2"},
            {"op": "status", "head": 11},
            {"op": "offer_state", "head": 11, "item": "S4"},
            {"op": "status", "head": 11},
            {"op": "keep_migration", "head": 11, "report": "R2"},
            {"op": "keep_migration", "head": 11, "report": "R3"},
            {"op": "status", "head": 11},
            {"op": "keep_migration", "head": 11, "report": "R1"},
            {"op": "status", "head": 11},
            {"op": "offer_state", "head": 11, "item": "S5"},
            {"op": "status", "head": 11},
            {"op": "offer_grant", "head": 11, "item": "G9"},
        ]),
        ("pending", "items judged again as the list moves: a signer added, a kid committed; a removed signer's state stays applied", [
            {"op": "offer_state", "head": 9, "item": "S6"},
            {"op": "offer_state", "head": 9, "item": "S6", "now": JUDGE_NOW + 1},
            {"op": "list_moved", "head": 10, "now": JUDGE_NOW + 2},
            {"op": "status", "head": 10},
            {"op": "list_moved", "head": 11, "now": JUDGE_NOW + 3},
            {"op": "status", "head": 11},
            {"op": "offer_grant", "head": 10, "item": "G2"},
            {"op": "list_moved", "head": 11},
            {"op": "list_moved", "head": 12},
            {"op": "status", "head": 12},
            {"op": "offer_state", "head": 9, "item": "S2"},
            {"op": "list_moved", "head": 11},
        ]),
        ("locked", "a grant while the cred agent is locked: pending, opened at the unlock", [
            {"op": "offer_grant", "head": 11, "item": "G2", "locked": True},
            {"op": "status", "head": 11, "locked": True},
            {"op": "list_moved", "head": 11, "locked": True},
            {"op": "list_moved", "head": 11},
            {"op": "status", "head": 11},
        ]),
        ("bounded", "at most 8 pending items (a ninth drops the oldest), each for 24 h", [
            *[{"op": "offer_state", "head": 11, "item": f"P{i}", "now": JUDGE_NOW + i} for i in range(9)],
            {"op": "take_dropped", "head": 11},
            {"op": "status", "head": 11},
            {"op": "status", "head": 11, "now": JUDGE_NOW + 1 + DAY_MS},
            {"op": "list_moved", "head": 11, "now": JUDGE_NOW + 1 + DAY_MS},
            {"op": "list_moved", "head": 11, "now": JUDGE_NOW + 9 + DAY_MS},
            {"op": "status", "head": 11, "now": JUDGE_NOW + 9 + DAY_MS},
        ]),
        ("refusals", "refusals keep nothing; a seal that doesn't open; a frozen list judged at its last head", [
            {"op": "offer_state", "head": 11, "item": "S7"},
            {"op": "offer_state", "head": 11, "item": "S9"},
            {"op": "offer_state", "head": 11, "item": "S11"},
            {"op": "offer_state", "head": 11, "item": "S10"},
            {"op": "offer_grant", "head": 11, "item": "G7"},
            {"op": "offer_grant", "head": 11, "item": "G8"},
            {"op": "offer_grant", "head": 11, "item": "G4"},
            {"op": "status", "head": 11},
            {"op": "status", "head": "frozen-11"},
            {"op": "offer_state", "head": "frozen-11", "item": "S4"},
            {"op": "offer_grant", "head": "frozen-11", "item": "G2"},
            {"op": "status", "head": "frozen-11"},
        ]),
        ("retired", "R-9: an applied on retires every kid listed after its own, for good: KID1 stays refused through the next rotation, KID2 opens until on KID3", [
            {"op": "offer_grant", "head": 8, "item": "G1"},
            {"op": "offer_state", "head": 8, "item": "S2"},
            {"op": "list_moved", "head": 11},
            {"op": "offer_grant", "head": 11, "item": "G2"},
            {"op": "offer_state", "head": 11, "item": "S4"},
            {"op": "status", "head": 11},
            {"op": "offer_state", "head": 11, "item": "S5"},
            {"op": "status", "head": 11},
            {"op": "list_moved", "head": 17},
            {"op": "status", "head": 17},
            {"op": "offer_grant", "head": 17, "item": "G16"},
            {"op": "offer_state", "head": 17, "item": "S21"},
            {"op": "status", "head": 17},
            {"op": "offer_state", "head": 17, "item": "S22"},
            {"op": "status", "head": 17},
            {"op": "offer_grant", "head": 17, "item": "G1"},
            {"op": "status", "head": 17},
        ]),
        ("removed-signer", "a pending item whose signer is removed by the time it is judged again: refused at the new head, never applied on its old judgement", [
            {"op": "offer_state", "head": 9, "item": "S6"},
            {"op": "offer_grant", "head": 9, "item": "G3"},
            {"op": "status", "head": 9},
            {"op": "list_moved", "head": 12},
            {"op": "status", "head": 12},
        ]),
        ("settled", "a pending grant offered again and opened: settled, no pending copy left", [
            {"op": "offer_grant", "head": 10, "item": "G2"},
            {"op": "status", "head": 10},
            {"op": "offer_grant", "head": 11, "item": "G2"},
            {"op": "status", "head": 11},
            {"op": "list_moved", "head": 11},
            {"op": "offer_grant", "head": 11, "item": "G17"},
        ]),
    ]:
        out, _ = book_steps(lists, by_name, reports, steps)
        books.append({"name": name, "note": note, "steps": out})
    # Each book is the one it was built for.
    rotation = books[1]["steps"]
    assert rotation[3]["expect"]["status"]["need"] == "grant" and rotation[3]["expect"]["status"]["state"] is None
    assert rotation[9]["expect"] == {"result": "kept"}
    assert rotation[10]["expect"]["status"]["need"] is None, "rows left: no on asked"
    assert rotation[12]["expect"]["status"]["need"] == "on"
    assert rotation[14]["expect"]["may_open"] == {KID2: True, KID1: False}
    assert rotation[15]["expect"] == {"outcome": "refused", "code": "key_conflict"}
    pending = books[2]["steps"]
    assert pending[4]["expect"]["states"] == [["S6", "applied", None]]
    assert pending[9]["expect"]["status"]["state"] == "enabling"
    assert books[4]["steps"][9]["expect"] == {"dropped": ["P0"]}
    assert books[4]["steps"][11]["expect"]["status"]["pending"] == 7, "an expired item isn't counted"
    assert books[5]["steps"][8]["expect"]["status"]["need"] is None
    retired = books[6]["steps"]
    assert retired[5]["expect"]["may_open"] == {KID2: True, KID1: True}
    assert retired[7]["expect"]["may_open"] == {KID2: True, KID1: False}
    assert retired[7]["expect"]["status"]["retired"] == [KID1]
    assert retired[9]["expect"]["status"]["need"] == "grant"
    assert retired[9]["expect"]["may_open"] == {KID3: False, KID2: True, KID1: False}, "KID1 never opens again"
    assert retired[12]["expect"]["may_open"] == {KID3: True, KID2: True, KID1: False}
    assert retired[14]["expect"]["may_open"] == {KID3: True, KID2: False, KID1: False}
    assert retired[14]["expect"]["status"]["retired"] == [KID2, KID1]
    assert retired[15]["expect"] == {"outcome": "duplicate", "code": None}
    assert retired[16]["expect"]["may_open"][KID1] is False
    removed = books[7]["steps"]
    assert removed[3]["expect"]["states"] == [["S6", "refused", "signer_not_manager"]]
    assert removed[3]["expect"]["grants"] == [["G3", "refused", "signer_not_manager"]]
    settled = books[8]["steps"]
    assert settled[1]["expect"]["status"]["pending"] == 1 and settled[2]["expect"] == {"outcome": "applied", "code": None}
    assert settled[3]["expect"]["status"]["pending"] == 0
    assert settled[4]["expect"] == {"states": [], "grants": [], "dropped": []}
    assert settled[5]["expect"] == {"outcome": "refused", "code": "open_failed"}

    # The ops.
    def status_of(steps, head, locked=False):
        _, book = book_steps(lists, by_name, reports, steps)
        return book, book.status(lists[head], locked, JUDGE_NOW)

    _, no_key = status_of([], 7)
    _, lacking = status_of([{"op": "offer_grant", "head": 8, "item": "G1"}, {"op": "offer_state", "head": 8, "item": "S2"}], 11)
    _, state_needed = status_of([{"op": "offer_grant", "head": 11, "item": "G2"}, {"op": "offer_grant", "head": 11, "item": "G1"}], 11)
    book_on, on_needed = status_of([
        {"op": "offer_grant", "head": 11, "item": "G2"},
        {"op": "offer_state", "head": 11, "item": "S4"},
        {"op": "keep_migration", "head": 11, "report": "R1"},
    ], 11)
    _, rows_left = status_of([
        {"op": "offer_grant", "head": 11, "item": "G2"},
        {"op": "offer_state", "head": 11, "item": "S4"},
        {"op": "keep_migration", "head": 11, "report": "R3"},
    ], 11)
    assert rows_left["status"]["need"] is None
    _, locked = status_of([], 11, locked=True)
    assert on_needed["status"]["need"] == "on" and state_needed["status"]["need"] == "state"
    migration = migration_wire(r1)
    infos = [
        ("no_key_yet", key_info_message(RE, no_key, None)),
        ("lacking", key_info_message(RE, lacking, None)),
        ("state_needed", key_info_message(RE, state_needed, None)),
        ("on_needed", key_info_message(RE, on_needed, migration)),
        ("locked", key_info_message(RE, locked, None)),
        ("migrating_with_rows_left", key_info_message(RE, rows_left, migration_wire(r3))),
        ("migrating_with_the_most_rows_left", key_info_message(RE, rows_left, dict(migration_wire(r3), remaining=MAX_REMAINING))),
    ]
    on_info = infos[3][1]
    lack_info = infos[1][1]
    no_key_info = infos[0][1]
    locked_info = infos[4][1]
    d = ("data",)

    key_get_msg = session({"v": 1, "op": "key_get", "id": ID})
    s4w, g1w, g2w = by_name["S4"]["wire"], by_name["G1"]["wire"], by_name["G2"]["wire"]
    put_both = session({"v": 1, "op": "key_put", "id": ID, "state": s4w, "grants": [g2w, g1w]})
    eight = [by_name[f"G{i}"]["wire"] for i in range(1, 9)]
    nine = eight + [by_name["G9"]["wire"]]
    result_both = session({"v": 1, "op": "key_put_result", "id": RE, "re": ID, "state": {"outcome": "applied"},
                           "grants": [{"outcome": "pending", "code": "locked"}, {"outcome": "applied"}]})
    key_ops = {
        "note": "Each case's text is a session message as received; `valid` is whether the strict reader takes it (shapes only: statements, signatures and seals are the judgement's). ids: " + ID + " (the request's), " + RE + ".",
        "key_get": ops_cases("key_get", key_get_ok, [("key_get", key_get_msg)], [
            ("an_unknown_field", edited(key_get_msg, setter(d + ("x",), 1))),
            ("no_id", edited(key_get_msg, drop("id"))),
            ("an_id_of_v5", edited(key_get_msg, setter(d + ("id",), V5))),
            ("an_upper_case_id", edited(key_get_msg, setter(d + ("id",), ID.upper()))),
            ("a_null_id", edited(key_get_msg, setter(d + ("id",), None))),
            ("v_2", edited(key_get_msg, setter(d + ("v",), 2))),
            ("another_op", edited(key_get_msg, setter(d + ("op",), "key_put"))),
            ("another_family", edited(key_get_msg, setter(("type",), "terminal"))),
        ], [("a_duplicate_id", '{"type":"session","data":{"v":1,"op":"key_get","id":"' + ID + '","id":"' + RE + '"}}')]),
        "key_info": ops_cases("key_info", key_info_ok, infos, [
            ("an_unknown_field", edited(on_info, setter(d + ("x",), 1))),
            ("no_pending", edited(on_info, drop("pending"))),
            ("a_re_of_v5", edited(on_info, setter(d + ("re",), V5))),
            ("a_device_id_outside_the_id_rule", edited(on_info, setter(d + ("device_id",), "host a"))),
            ("a_device_pub_of_31_bytes", edited(on_info, setter(d + ("device_pub",), std_b64(b"\x01" * 31)))),
            ("a_device_pub_in_base64url", edited(on_info, setter(d + ("device_pub",), std_b64(b"\xfb" * 32).replace("+", "-")))),
            ("an_upper_case_kid", edited(on_info, setter(d + ("current_kid",), KID2.upper()))),
            ("pending_9", edited(on_info, setter(d + ("pending",), 9))),
            ("a_held_kid_twice", edited(on_info, setter(d + ("held",), [KID2, KID2]))),
            ("locked_with_keys_held", edited(on_info, setter(d + ("locked",), True))),
            ("lacking_a_held_kid", edited(on_info, setter(d + ("lacking",), KID2))),
            ("a_state_of_another_kid", edited(on_info, setter(d + ("state",), {"kid": KID1, "mode": "enabling"}))),
            ("a_state_mode_off", edited(on_info, setter(d + ("state",), {"kid": KID2, "mode": "off"}))),
            ("a_migration_under_on", edited(on_info, setter(d + ("state",), {"kid": KID2, "mode": "on"}))),
            ("need_on_without_a_migration", edited(on_info, setter(d + ("migration",), None))),
            ("need_grant_with_the_key_held", edited(on_info, setter(d + ("need",), "grant"))),
            ("need_state_with_a_state", edited(on_info, setter(d + ("need",), "state"))),
            ("an_unknown_need", edited(on_info, setter(d + ("need",), "unlock"))),
            ("a_head_at_seq_0", edited(on_info, setter(d + ("head", "seq"), 0))),
            ("no_current_kid_but_a_held_one", edited(on_info, setter(d + ("current_kid",), None))),
            ("lacking_another_kid", edited(lack_info, setter(d + ("lacking",), KID1))),
            ("v_2", edited(on_info, setter(d + ("v",), 2))),
            ("need_while_locked", edited(locked_info, setter(d + ("need",), "grant"))),
            ("lacking_while_locked", edited(locked_info, setter(d + ("lacking",), KID2))),
            ("a_migration_without_a_state", edited(edited(on_info, setter(d + ("state",), None)), setter(d + ("need",), None))),
            ("a_migration_of_another_kid", edited(on_info, setter(d + ("migration", "kid"), KID1))),
            ("need_on_with_rows_left", edited(on_info, setter(d + ("migration", "remaining"), 37))),
            ("a_migration_without_remaining", edited(on_info, lambda m: m["data"]["migration"].pop("remaining"))),
            ("a_migration_remaining_negative", edited(on_info, setter(d + ("migration", "remaining"), -1))),
            ("a_migration_remaining_over_2_53", edited(on_info, setter(d + ("migration", "remaining"), MAX_REMAINING + 1))),
            ("a_migration_remaining_a_string", edited(on_info, setter(d + ("migration", "remaining"), "37"))),
            ("a_migration_remaining_a_bool", edited(on_info, setter(d + ("migration", "remaining"), True))),
            ("a_migration_remaining_null", edited(on_info, setter(d + ("migration", "remaining"), None))),
            ("a_migration_with_an_extra_field", edited(on_info, setter(d + ("migration", "x"), 1))),
            ("a_state_without_a_current_kid", edited(no_key_info, setter(d + ("state",), {"kid": KID2, "mode": "enabling"}))),
            ("a_need_without_a_current_kid", edited(no_key_info, setter(d + ("need",), "grant"))),
            ("lacking_without_a_current_kid", edited(no_key_info, setter(d + ("lacking",), KID2))),
            ("a_migration_without_a_current_kid", edited(no_key_info, setter(d + ("migration",), migration))),
            ("pending_negative", edited(on_info, setter(d + ("pending",), -1))),
            ("pending_a_string", edited(on_info, setter(d + ("pending",), "1"))),
            ("pending_a_bool", edited(on_info, setter(d + ("pending",), True))),
        ], [("pending_a_float", compact(on_info).replace('"pending":0', '"pending":0.5')),
            ("a_migration_remaining_a_float", compact(on_info).replace('"remaining":0', '"remaining":0.5'))]),
        "key_put": ops_cases("key_put", key_put_ok, [
            ("state_and_grants", put_both),
            ("grants_only", session({"v": 1, "op": "key_put", "id": ID, "grants": [g2w]})),
            ("state_only", session({"v": 1, "op": "key_put", "id": ID, "state": s4w, "grants": []})),
            ("eight_grants", session({"v": 1, "op": "key_put", "id": ID, "grants": eight})),
            ("a_statement_that_isnt_one", session({"v": 1, "op": "key_put", "id": ID, "state": {"statement": std_b64(b"x"), "signature": std_b64(b"y")}, "grants": []})),
        ], [
            ("no_item", session({"v": 1, "op": "key_put", "id": ID, "grants": []})),
            ("nine_grants", session({"v": 1, "op": "key_put", "id": ID, "grants": nine})),
            ("a_null_state", edited(put_both, setter(d + ("state",), None))),
            ("no_grants", edited(put_both, drop("grants"))),
            ("grants_not_an_array", edited(put_both, setter(d + ("grants",), {}))),
            ("an_unknown_field", edited(put_both, setter(d + ("x",), 1))),
            ("an_id_of_v5", edited(put_both, setter(d + ("id",), V5))),
            ("a_grant_with_an_extra_field", edited(put_both, setter(d + ("grants", 0, "x"), 1))),
            ("a_grant_ciphertext_in_base64url", edited(put_both, setter(d + ("grants", 0, "ciphertext"), "-_-_"))),
            ("a_state_signature_over_1_kib", edited(put_both, setter(d + ("state", "signature"), std_b64(b"\x00" * 1025)))),
            ("a_state_with_an_extra_field", edited(put_both, setter(d + ("state", "x"), 1))),
        ], [("a_duplicate_id", compact(put_both).replace('"id":"' + ID + '"', '"id":"' + ID + '","id":"' + ID + '"'))]),
        "key_put_result": ops_cases("key_put_result", key_put_result_ok, [
            ("state_and_grants", result_both),
            ("grants_only", session({"v": 1, "op": "key_put_result", "id": RE, "re": ID, "grants": [
                {"outcome": "refused", "code": "bad_signature", "detail": "the signature doesn't verify with the signer's auth_key (64 bytes, low S)"}]})),
            ("each_outcome", session({"v": 1, "op": "key_put_result", "id": RE, "re": ID, "grants": [
                {"outcome": "applied"}, {"outcome": "duplicate"}, {"outcome": "pending", "code": "kid_not_listed"},
                {"outcome": "refused", "code": "key_conflict"}]})),
        ], [
            ("an_unknown_field", edited(result_both, setter(d + ("x",), 1))),
            ("no_grants", edited(result_both, drop("grants"))),
            ("a_null_state", edited(result_both, setter(d + ("state",), None))),
            ("pending_without_a_code", edited(result_both, setter(d + ("grants", 0), {"outcome": "pending"}))),
            ("applied_with_a_code", edited(result_both, setter(d + ("grants", 1), {"outcome": "applied", "code": "malformed"}))),
            ("refused_with_a_pending_code", edited(result_both, setter(d + ("grants", 0), {"outcome": "refused", "code": "locked"}))),
            ("refused_with_the_builders_code", edited(result_both, setter(d + ("grants", 0), {"outcome": "refused", "code": "signing_failed"}))),
            ("an_unknown_outcome", edited(result_both, setter(d + ("state",), {"outcome": "accepted"}))),
            ("a_detail_with_a_control_character", edited(result_both, setter(d + ("grants", 0), {"outcome": "pending", "code": "locked", "detail": "a\nb"}))),
            ("an_empty_detail", edited(result_both, setter(d + ("grants", 0), {"outcome": "pending", "code": "locked", "detail": ""}))),
            ("a_detail_of_257_bytes", edited(result_both, setter(d + ("grants", 0), {"outcome": "pending", "code": "locked", "detail": "x" * 257}))),
            ("a_re_of_v5", edited(result_both, setter(d + ("re",), V5))),
            ("nine_grants", edited(result_both, setter(d + ("grants",), [{"outcome": "applied"}] * 9))),
            ("no_item", session({"v": 1, "op": "key_put_result", "id": RE, "re": ID, "grants": []})),
            ("applied_with_a_null_code", edited(result_both, setter(d + ("grants", 1), {"outcome": "applied", "code": None}))),
            ("duplicate_with_a_null_detail", edited(result_both, setter(d + ("grants", 1), {"outcome": "duplicate", "detail": None}))),
            ("pending_with_a_null_code", edited(result_both, setter(d + ("grants", 0), {"outcome": "pending", "code": None}))),
            ("a_null_detail", edited(result_both, setter(d + ("grants", 0), {"outcome": "pending", "code": "locked", "detail": None}))),
        ]),
        "answers": [
            {"put": "state_and_grants", "result": compact(result_both), "answers": True},
            {"put": "state_and_grants", "result": compact(edited(result_both, setter(d + ("re",), RE))), "answers": False},
            {"put": "state_and_grants", "result": compact(edited(result_both, drop("state"))), "answers": False},
            {"put": "state_and_grants", "result": compact(edited(result_both, setter(d + ("grants",), [{"outcome": "applied"}]))), "answers": False},
        ],
        "errors": [
            {"name": "forbidden", "code": "forbidden", "detail": "not a key custodian at the host's head"},
            {"name": "unsupported", "code": "unsupported_version", "detail": "host.keys is not advertised"},
            {"name": "busy_agent", "code": "busy", "detail": "the cred agent is unavailable"},
            {"name": "busy_calls", "code": "busy", "detail": "too many key calls"},
        ],
    }
    assert book_on.migration_served(lists[11]) is not None

    inputs_keys = {}
    for name, k in KEYS.items():
        entry = {}
        for part in ("auth_secret", "auth_pub", "enc_secret", "enc_pub", "host_secret", "host_pub", "sign_seed", "sign_pub"):
            if part in k:
                entry[part] = k[part].hex()
        if "auth_alg" in k:
            entry["auth_alg"] = k["auth_alg"]
        inputs_keys[name] = entry
    return {
        "schema": "atem-key-vectors-v1",
        "about": "K rotation v2 (designs/e2e-encryption.md \"K rotation v2 (#234)\"): a manager's atem-account-state-v2 and atem-grant-v2 (signed over their fields by a current P-256 manager's auth_key), the grant's seal to a host's device key under atem-grant-info-v2, the host's judgement of each item at its committed head, the book of what counts, the host.keys ops' messages and the host's migration report. Generated by scripts/gen-key-vectors.py, which first reproduces other code's known answers (the r9 test keys, log L, a push hint); every outcome is derived by the replay, the judgement, the book and the readers written there from the design's text.",
        "inputs": {
            "account_id": ACCOUNT,
            "genesis_hash": genesis,
            "judge_now": JUDGE_NOW,
            "keys_note": "r9 test keys: secret = SHA-256(enc([\"atem-r9-test-key\", label])) for '<device> auth', '<device> enc', 'host-a host_channel_key' and 'host-a device'; svc-discord's and the recovery key's as r9-vectors-keys.json publishes them",
            "keys": inputs_keys,
            "k": {kid: {"label": K_LABELS[kid], "secret": K[kid].hex()} for kid in (KID1, KID2, KID3)},
            "other_k": {"label": "K-other", "secret": OTHER_K.hex()},
            "host": {"account_id": ACCOUNT, "device_id": HOST, "device_secret": DEVICE_SECRET.hex(), "device_pub": DEVICE_PUB.hex()},
            "ikm_note": "a grant's ikmE = SHA-256(enc([\"atem-key-test-ikm\", name]))",
        },
        "chain": entries,
        "frozen": {"at": 11, "note": "a sibling of K11 (dev-mac removes svc-discord on K10's head, signed at T0 + 999): the list at 11 freezes; it is judged at its last committed head", "sibling": sibling},
        "heads": heads,
        "statements": stmts,
        "grants": grs,
        "judgements": judgements,
        "books": books,
        "key_ops": key_ops,
        "migration_reports": {"reports": [r1, r2, r3], "checks": report_checks},
    }


def main(argv):
    check = "--check" in argv
    paths = [a for a in argv if a != "--check"]
    if len(paths) != 1:
        print(__doc__)
        return 2
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if check:
        with open(paths[0], encoding="utf-8") as f:
            if f.read() != text:
                print(f"{paths[0]} differs from what the script makes")
                return 1
        print(f"{paths[0]} matches")
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(paths[0])), exist_ok=True)
    with open(paths[0], "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {paths[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
