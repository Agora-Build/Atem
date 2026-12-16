#!/usr/bin/env python3
"""Generates, or checks, the unlock custody vectors (Atem #234).

The formats are designs/e2e-encryption.md "Unlock custody (#234)": the
custody object (`atem-custody`) a host writes to the Station for each of its
custodians at every storage-key rotation, the Station's order of copies, a
custodian's checks, and the unlock grant a custodian signs back
(`atem-unlock-grant-v2`). This script writes them down a second time, from
that text, with Python's standard library and the `cryptography` package
only (as scripts/check-r9-vectors.py and scripts/gen-cred-vectors.py), and
no code of this repository:

- `enc`: a 4-byte big-endian length before every field, label first;
- RFC 8785 (JCS) for signed bodies, strict I-JSON (R9.1);
- Ed25519 (the host's `host_channel_key`, the unlock-auth key) and P-256
  ECDSA with SHA-256 (managers' `auth_key`s): the nonce of RFC 6979 §3.2
  written here, the signature as 64-byte r||s with low S;
- RFC 9180 HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
  ChaCha20-Poly1305, written here from the RFC; the ephemeral key of a seal
  is DeriveKeyPair(ikm_e) (RFC 9180 §7.1.3), which is what the `hpke` crate
  does with the first 32 bytes its RNG gives.

Before it writes anything it reproduces known answers other code computed:
the r9 test keys (r9-vectors-keys.json: secret = SHA-256(enc(["atem-r9-test-
key", label]))), log L's entry hashes and its managers' RFC 6979 signatures
(r9-vectors-membership-log.json), a push hint's host signature and seal
(r9-vectors-push-hint.json: the same JSON signed object, host key and HPKE
suite a custody object uses), and step 2a's unlock request signature and
fixed unlock grant (src/memory/kat_tests.rs, e2e-encryption.md "Test vectors
(step 2a)"). So its primitives are the ones the shared core uses, and a
mismatch there is a format question, not a primitive one.

Every expectation is derived, not hand-typed: a device-list replay written
here (signatures, hash links, roles, hosts) gives each head's custodians and
the host's keys. Each of these is written here from the design's text, in
the design's order, and gives every outcome:
- a custodian's reader, and the bridge's check;
- the Station's put rule and what it deletes at each head;
- the host's reading of the Station's answers (its write log);
- a custodian's check of an unlock request, with the window W (7 days,
  owner decision 2026-12-14) and the stale-key confirmation;
- the release log's alarm;
- the host's check of a grant, and the home Astation's branch.

The script refuses unless each outcome is the one its case was built for.

Usage:
  python3 -I scripts/gen-custody-vectors.py OUT.json          # write
  python3 -I scripts/gen-custody-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/custody/custody-v1.json.
"""

import base64
import copy
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
import unicodedata

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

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
    return sha256(enc(["atem-custody-test-ikm", name]))


def load(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------ test keys

ACCOUNT = "acct-test-1"
HOST = "host-a"
UNLOCK_AUTH_SEED = b"\x33" * 32  # step 0-1's unlock-auth key
RESET_UNLOCK_AUTH_SEED = b"\x34" * 32  # the same host's after a reset (fresh keys)
AGAIN_UNLOCK_AUTH_SEED = b"\x36" * 32  # the same host's after `atem pair verify --again` (device keys kept)
E_SECRET = b"\xaa" * 32  # step 2a's single-use unlock key E


def keys():
    """Every key the vectors use, by name: r9 test keys by their labels."""
    k = {}
    for name in ("dev-mac", "dev-phone", "dev-ipad", "dev-evil", "dev-newmac"):
        k[name] = {
            "auth_alg": "p256",
            "auth_secret": test_secret(f"{name} auth"),
            "enc_secret": test_secret(f"{name} enc"),
        }
    k["dev-desk"] = {
        "auth_alg": "ed25519",
        "auth_secret": test_secret("dev-desk auth"),
        "enc_secret": test_secret("dev-desk enc"),
    }
    for name, label in (
        ("host-a", "host-a host_channel_key"),
        ("host-a-gen-2", "host-a host_channel_key gen 2"),
        ("host-evil", "host-evil host_key"),
        ("host-b", "host-b host_channel_key"),
    ):
        k[name] = {"host_secret": test_secret(label)}
    for name, entry in k.items():
        if "auth_secret" in entry:
            entry["auth_pub"] = (p256_public if entry["auth_alg"] == "p256" else ed_public)(entry["auth_secret"])
            entry["enc_pub"] = x_public(entry["enc_secret"])
        else:
            entry["host_pub"] = ed_public(entry["host_secret"])
    return k


KEYS = keys()

# ---------------------------------------------- known answers (others' own)


def self_check():
    """Fails unless the primitives above give other code's known answers."""
    published = load("r9-vectors-keys.json")["keys"]
    for name in ("dev-mac", "dev-phone", "dev-ipad", "dev-evil", "dev-newmac", "dev-desk"):
        assert KEYS[name]["auth_pub"].hex() == published[name]["auth"]["pub_hex"], f"{name} auth"
        assert KEYS[name]["enc_pub"].hex() == published[name]["enc"]["pub_hex"], f"{name} enc"
    for name in ("host-a", "host-a-gen-2", "host-evil", "host-b"):
        assert KEYS[name]["host_pub"].hex() == published[name]["host_key"]["pub_hex"], f"{name} host_key"

    # Log L: entry hashes, links, and dev-mac's RFC 6979 signatures.
    log = load("r9-vectors-membership-log.json")
    for item in log["log"]:
        body = item["entry"]["body"]
        text = jcs(body)
        assert text == item["jcs"], f"{item['label']}: jcs"
        assert sha256(enc(["atem-membership-hash-v1", text])).hex() == item["entry_hash"], f"{item['label']}: hash"
        if body["signer"] == "dev-mac":
            sig = p256_sign(KEYS["dev-mac"]["auth_secret"], enc(["atem-membership-entry-v1", text]))
            assert b64u(sig) == item["entry"]["sig"], f"{item['label']}: RFC 6979 signature"

    # A push hint: the host's Ed25519 signature over enc([label, jcs(body)])
    # and its HPKE seal from ikm_e (the same object shape and suite).
    hints = load("r9-vectors-push-hint.json")
    hint, details = hints["open"][0], hints["open_details"][0]
    signing_input = enc(["atem-push-hint-v1", jcs(hint["body"])])
    assert signing_input.hex() == details["signing_input_hex"], "push hint signing input"
    assert b64u(ed_sign(KEYS["host-a"]["host_secret"], signing_input)) == hint["sig"], "push hint signature"
    enc_key, ct = hpke_seal(
        KEYS["dev-phone"]["enc_pub"],
        bytes.fromhex(details["info_hex"]),
        details["plain_jcs"].encode("utf-8"),
        bytes.fromhex(details["ikmE_hex"]),
    )
    assert (enc_key.hex(), ct.hex()) == (details["enc_hex"], details["ct_hex"]), "push hint seal"
    assert enc_kid(KEYS["dev-phone"]["enc_pub"]) == details["enc_kid"], "enc_kid"

    # Step 2a (src/memory/kat_tests.rs): the unlock request's Ed25519
    # signature, and the fixed unlock grant (RFC 6979 by 32 x 55, opened
    # with E to the storage key 32 x ee).
    request = bytes.fromhex(
        "000000166174656d2d756e6c6f636b2d726571756573742d763100000006616363742d31000000056465762d31"
        "00000006626f6f742d31000000000000002014ca9e4d387bccf35746e0407daaacc6b28a4f8445ef5a5158894d"
        "b983e2407000000020bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00000008"
        "0000000068e77800000000083061316232633364"
    )
    assert ed_sign(UNLOCK_AUTH_SEED, request).hex() == (
        "e82afd604b8697c54433e33fc7f2f1cf168ad248e0c620edb2c2e470d7908a2c"
        "f71362934c8c33f2c9449f27f52d4de6076ad7e2fa16fa87c274192ca3b58008"
    ), "unlock request signature"
    assert x_public(E_SECRET).hex() == "14ca9e4d387bccf35746e0407daaacc6b28a4f8445ef5a5158894db983e24070"
    grant = bytes.fromhex(
        "000000146174656d2d756e6c6f636b2d6772616e742d763100000006616363742d3100000008000000000000"
        "0001000000056465762d31000000083061316232633364000000201301ff47099849bf273dbf5b62df77365f"
        "305991efd763d2621b35670db65b9d000000205222490f82b684dbfb043d64c9d213e4e4c38b048d083744f7"
        "8437455a165be5"
    )
    assert p256_sign(b"\x55" * 32, grant).hex() == (
        "ac2e60b3834f1f0907a8eb22a04f5b15b86f5388d16e074b1fd694e2c646088f"
        "74ac5f849c1c9ad9c20647164d8e0f8b9efb730058ec9d42c78e54306a58746d"
    ), "unlock grant signature"
    opened = hpke_open(
        E_SECRET,
        bytes.fromhex("8e5c2c633c06326dfba94d9a717724ca1542bd07e800b99e1f12dd9efb95c341"),
        bytes.fromhex(
            "4eccc2f528b4d5cf884cd9049545cb96d804ddca7c2e943fe101ced564bff96d8a7150a4fdfa3fad8b11d9697da64109"
        ),
        unlock_info("acct-1", "dev-1", "0a1b2c3d", sha256(request)),
    )
    assert opened == b"\xee" * 32, "the fixed unlock grant"


# ------------------------------------------------------------ device list

ENTRY_LABEL = "atem-membership-entry-v1"
ENTRY_HASH = "atem-membership-hash-v1"


def member_json(name, roles):
    k = KEYS[name]
    return {
        "auth_key": {"alg": k["auth_alg"], "pub": b64u(k["auth_pub"])},
        "device_id": name,
        "enc_key": {"alg": "x25519", "pub": b64u(k["enc_pub"])},
        "kind": "native",
        "roles": sorted(roles),
    }


def chain():
    """Log L (E1-E6), then this file's own entries C7-C10, each signed by
    dev-mac (a manager in effect at seq-1) with RFC 6979."""
    log = load("r9-vectors-membership-log.json")
    entries = []
    for item in log["log"]:
        entries.append(
            {
                "label": item["label"],
                "entry": item["entry"],
                "jcs": item["jcs"],
                "entry_hash": item["entry_hash"],
                "from": "r9-vectors-membership-log.json",
            }
        )
    genesis = log["genesis_hash"]
    more = [
        ("C7", "an Ed25519 native manager (dev-desk): a manager, never a custodian",
         {"action": "add", "member": member_json("dev-desk", ["control", "manage", "view"])}),
        ("C8", "dev-phone demoted to control and view: no longer a custodian",
         {"action": "set_roles", "device_id": "dev-phone", "roles": ["control", "view"]}),
        ("C9", "host-a verified again (`atem pair verify --again`): a newer add_host, generation 2",
         {"action": "add_host", "host": {"host_id": HOST, "host_key": {"alg": "ed25519", "pub": b64u(KEYS["host-a-gen-2"]["host_pub"])}, "host_trust_gen": 2}}),
        ("C10", "host-a removed",
         {"action": "remove_host", "host_id": HOST}),
        ("C11", "dev-phone given manage again: a custodian again",
         {"action": "set_roles", "device_id": "dev-phone", "roles": ["control", "manage", "view"]}),
        ("C12", "dev-mac pairs a new host, host-b (generation 1)",
         {"action": "add_host", "host": {"host_id": "host-b", "host_key": {"alg": "ed25519", "pub": b64u(KEYS["host-b"]["host_pub"])}, "host_trust_gen": 1}}),
        ("C13", "a new manager, dev-newmac, promoted while host-b is locked",
         {"action": "add", "member": member_json("dev-newmac", ["control", "manage", "view"])}),
    ]
    prev = entries[-1]["entry_hash"]
    seq = len(entries)
    for label, note, action in more:
        seq += 1
        body = {
            "account_id": ACCOUNT,
            "genesis_hash": genesis,
            "prev_hash": prev,
            "seq": seq,
            "signed_at": 1793264000000 + (seq - 7) * 1000,
            "signer": "dev-mac",
            "type": "atem-membership-entry",
            "v": 1,
        }
        body.update(action)
        text = jcs(body)
        sig = p256_sign(KEYS["dev-mac"]["auth_secret"], enc([ENTRY_LABEL, text]))
        entry_hash = sha256(enc([ENTRY_HASH, text])).hex()
        entries.append({"label": label, "note": note, "entry": {"body": body, "sig": b64u(sig)}, "jcs": text, "entry_hash": entry_hash})
        prev = entry_hash
    return genesis, entries


class ListState:
    """A device list at one head, as a verifier derives it (the parts the
    custody rules read): members with their keys, roles and standing, and
    each host's add_host records since its latest remove_host."""

    def __init__(self):
        self.members = {}
        self.hosts = {}  # host_id -> {"tenure": [ {gen, key, seq} ], "removed": bool}
        self.hashes = {}  # seq -> entry hash (hex)
        self.seq = 0
        self.account = None
        self.genesis = None

    def head(self):
        return {"seq": self.seq, "hash": self.hashes[self.seq]}

    def custodians(self):
        """Native members in effect holding `manage` whose `auth_key` is P-256."""
        return sorted(
            d for d, m in self.members.items()
            if m["status"] == "active" and m["kind"] == "native" and "manage" in m["roles"] and m["alg"] == "p256"
        )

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

    def host_tenure(self, host_id):
        h = self.hosts.get(host_id)
        if h is None or h["removed"]:
            return None
        return h["tenure"]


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
        if body["action"] == "genesis":
            assert h == genesis_hash
            state.account, state.genesis = body["account_id"], h
            m = body["member"]
            signer_key = (m["auth_key"]["alg"], b64u_decode(m["auth_key"]["pub"]))
        else:
            assert body["account_id"] == state.account and body["genesis_hash"] == state.genesis
            s = state.members[signer]
            assert s["status"] == "active" and "manage" in s["roles"], "signer in effect"
            signer_key = (s["alg"], s["pub"])
        sig = b64u_decode(item["entry"]["sig"])
        alg, pub = signer_key
        ok = p256_verify(pub, sig, enc([ENTRY_LABEL, text])) if alg == "p256" else ed_verify(pub, sig, enc([ENTRY_LABEL, text]))
        assert ok, f"{item['label']}: signature"
        action = body["action"]
        if action in ("genesis", "add"):
            m = body["member"]
            state.members[m["device_id"]] = {
                "kind": m["kind"],
                "alg": m["auth_key"]["alg"],
                "pub": b64u_decode(m["auth_key"]["pub"]),
                "enc": b64u_decode(m["enc_key"]["pub"]) if "enc_key" in m else None,
                "roles": set(m["roles"]),
                "status": "active",
            }
        elif action == "remove":
            state.members[body["device_id"]]["status"] = "removed"
        elif action == "set_roles":
            state.members[body["device_id"]]["roles"] = set(body["roles"])
        elif action == "add_host":
            host = body["host"]
            record = {"gen": host["host_trust_gen"], "key": b64u_decode(host["host_key"]["pub"]), "seq": body["seq"]}
            h_state = state.hosts.get(host["host_id"])
            if h_state is None or h_state["removed"]:
                state.hosts[host["host_id"]] = {"tenure": [record], "removed": False}
            else:
                assert record["gen"] > h_state["tenure"][-1]["gen"]
                h_state["tenure"].append(record)
        elif action == "remove_host":
            state.hosts[body["host_id"]]["removed"] = True
        else:
            raise AssertionError(f"action {action} not modelled")
        state.seq = body["seq"]
        state.hashes[state.seq] = h
        states[state.seq] = copy.deepcopy(state)
        prev = h
    return states




# ------------------------------------------------------------ the object

LABEL = "atem-custody-v1"
SEAL = "atem-custody-seal-v1"
KEY_CHECK = "atem-custody-key-check-v1"
BODY_KEYS = {
    "type", "v", "account_id", "genesis_hash", "host_id", "host_trust_gen", "unlock_auth_pub",
    "custodian", "epoch", "storage_kid", "prev_storage_kid", "key_check", "created_at", "signed_at_head",
    "sealed_hash",
}
OPTIONAL = {"prev_storage_kid"}
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def own_id_ok(text):
    """A host's own id: 1 to 128 bytes of UTF-8 with no control, format,
    line or paragraph separator character."""
    return 1 <= len(text.encode()) <= 128 and not any(
        unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in text)
KID_RE = re.compile(r"[0-9a-f]{8}")
HEX16_RE = re.compile(r"[0-9a-f]{16}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
MAX_BODY_BYTES = 4096
MAX_OBJECT_BYTES = 16 * 1024
DAY_MS = 86_400_000
W_MS = 7 * DAY_MS  # C1's window W: 7 days (owner decision, 2026-12-14)


def key_check(account_id, host_id, gen, epoch, kid, key):
    """`SHA-256(enc(["atem-custody-key-check-v1", account_id, host_id,
    u64(host_trust_gen), u64(epoch), storage_kid, storage_key]))`."""
    return sha256(enc([KEY_CHECK, account_id, host_id, u64(gen), u64(epoch), kid, key]))


def seal_info(body):
    """`info = enc(["atem-custody-seal-v1", account_id, genesis_hash,
    host_id, u64(host_trust_gen), unlock_auth_pub, custodian.device_id,
    custodian.enc_kid, u64(epoch), storage_kid, prev_storage_kid or "",
    u64(created_at)])`: genesis_hash and unlock_auth_pub raw (32 bytes),
    enc_kid its 16 hex characters."""
    return enc(
        [
            SEAL,
            body["account_id"],
            bytes.fromhex(body["genesis_hash"]),
            body["host_id"],
            u64(body["host_trust_gen"]),
            b64u_decode(body["unlock_auth_pub"]),
            body["custodian"]["device_id"],
            body["custodian"]["enc_kid"],
            u64(body["epoch"]),
            body["storage_kid"],
            body.get("prev_storage_kid", ""),
            u64(body["created_at"]),
        ]
    )


def signing_input(body, label=LABEL):
    return enc([label, jcs(body)])


def make_object(
    name,
    *,
    host=HOST,
    host_key="host-a",
    gen=1,
    custodian="dev-mac",
    epoch,
    kid,
    prev=None,
    created_at,
    head,
    storage_key,
    unlock_seed=UNLOCK_AUTH_SEED,
    account=ACCOUNT,
    genesis=None,
    enc_pub=None,
    aad=b"",
    info_from=None,
    label=LABEL,
    plaintext=None,
    check_key=None,
    mutate_after=None,
):
    """A custody object and how it was made. `info_from` seals under another
    body's info; `check_key` computes key_check over another key;
    `mutate_after` edits the wire object after signing."""
    enc_pub = enc_pub or KEYS[custodian]["enc_pub"]
    body = {
        "type": "atem-custody",
        "v": 1,
        "account_id": account,
        "genesis_hash": genesis or GENESIS,
        "host_id": host,
        "host_trust_gen": gen,
        "unlock_auth_pub": b64u(ed_public(unlock_seed)),
        "custodian": {"device_id": custodian, "enc_kid": enc_kid(enc_pub)},
        "epoch": epoch,
        "storage_kid": kid,
    }
    if prev is not None:
        body["prev_storage_kid"] = prev
    body["key_check"] = key_check(account, host, gen, epoch, kid, check_key or storage_key).hex()
    body["created_at"] = created_at
    body["signed_at_head"] = head
    info = seal_info(info_from if info_from is not None else body)
    ikm = fixed_ikm(name)
    enc_key, ct = hpke_seal(enc_pub, info, storage_key if plaintext is None else plaintext, ikm, aad)
    body["sealed_hash"] = sealed_hash(enc_key, ct).hex()
    si = signing_input(body, label)
    sig = ed_sign(KEYS[host_key]["host_secret"], si)
    wire = {"body": body, "sig": b64u(sig), "enc": b64u(enc_key), "ct": b64u(ct)}
    if mutate_after:
        mutate_after(wire)
    details = {
        "jcs": jcs(wire["body"]) if _jcs_ok(wire["body"]) else None,
        "signing_input": si.hex(),
        "info": info.hex(),
        "ikm_e": ikm.hex(),
        "storage_key": storage_key.hex(),
        "signed_by": host_key,
    }
    if aad:
        details["aad"] = aad.hex()
    return wire, details


def _jcs_ok(value):
    try:
        jcs(value)
        return True
    except ValueError:
        return False


class Refused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _u64_ok(value, low=0):
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= MAX_SAFE


def parse_object(wire):
    """The structural read: exact fields and their grammar, the sealed
    part's sizes, the bounds. Nothing is verified or opened."""
    if not isinstance(wire, dict) or set(wire) != {"body", "sig", "enc", "ct"}:
        raise Refused("malformed", "exactly body, sig, enc and ct")
    body = wire["body"]
    if not isinstance(body, dict):
        raise Refused("malformed", "body")
    try:
        text = jcs(wire)
    except ValueError:
        raise Refused("malformed", "not strict I-JSON")
    if len(text.encode()) > MAX_OBJECT_BYTES or len(jcs(body).encode()) > MAX_BODY_BYTES:
        raise Refused("malformed", "too large")
    keys = set(body)
    if not (BODY_KEYS - OPTIONAL) <= keys or not keys <= BODY_KEYS:
        raise Refused("malformed", "fields")
    # `v` an integer 1 (Python's `True == 1`: a boolean isn't one).
    if body["type"] != "atem-custody" or not _u64_ok(body["v"], 1) or body["v"] != 1:
        raise Refused("malformed", "type or v")
    if not (isinstance(body["account_id"], str) and 1 <= len(body["account_id"].encode()) <= 128):
        raise Refused("malformed", "account_id")
    if not (isinstance(body["genesis_hash"], str) and HEX64_RE.fullmatch(body["genesis_hash"])):
        raise Refused("malformed", "genesis_hash")
    if not (isinstance(body["host_id"], str) and ID_RE.fullmatch(body["host_id"])):
        raise Refused("malformed", "host_id")
    for k in ("host_trust_gen", "epoch"):
        if not _u64_ok(body[k], 1):
            raise Refused("malformed", k)
    if not _u64_ok(body["created_at"]):
        raise Refused("malformed", "created_at")
    try:
        if len(b64u_decode(body["unlock_auth_pub"])) != 32:
            raise ValueError
    except (ValueError, TypeError):
        raise Refused("malformed", "unlock_auth_pub")
    c = body["custodian"]
    if not (isinstance(c, dict) and set(c) == {"device_id", "enc_kid"}):
        raise Refused("malformed", "custodian")
    if not (isinstance(c["device_id"], str) and ID_RE.fullmatch(c["device_id"])):
        raise Refused("malformed", "custodian.device_id")
    if not (isinstance(c["enc_kid"], str) and HEX16_RE.fullmatch(c["enc_kid"])):
        raise Refused("malformed", "custodian.enc_kid")
    if not (isinstance(body["storage_kid"], str) and KID_RE.fullmatch(body["storage_kid"])):
        raise Refused("malformed", "storage_kid")
    if "prev_storage_kid" in body:
        p = body["prev_storage_kid"]
        if not (isinstance(p, str) and KID_RE.fullmatch(p)) or p == body["storage_kid"]:
            raise Refused("malformed", "prev_storage_kid")
    for k in ("key_check", "sealed_hash"):
        if not (isinstance(body[k], str) and HEX64_RE.fullmatch(body[k])):
            raise Refused("malformed", k)
    h = body["signed_at_head"]
    if not (isinstance(h, dict) and set(h) == {"seq", "hash"} and _u64_ok(h["seq"], 1)
            and isinstance(h["hash"], str) and HEX64_RE.fullmatch(h["hash"])):
        raise Refused("malformed", "signed_at_head")
    try:
        sig = b64u_decode(wire["sig"])
        enc_key = b64u_decode(wire["enc"])
        ct = b64u_decode(wire["ct"])
    except (ValueError, TypeError):
        raise Refused("malformed", "sig, enc or ct")
    if len(sig) != 64 or len(enc_key) != 32 or len(ct) != 48:
        raise Refused("malformed", "sig 64, enc 32 and ct 48 bytes")
    return body, sig, enc_key, ct


def check_signed(state, wire):
    """Steps 1-7 (I2, I3): parse, binding, the head first (list_behind),
    the host, its newest generation only, the signature, the head's hash."""
    body, sig, enc_key, ct = parse_object(wire)
    if body["account_id"] != state.account or body["genesis_hash"] != state.genesis:
        raise Refused("binding")
    head = body["signed_at_head"]
    if head["seq"] > state.seq:
        raise Refused("list_behind")
    tenure = state.host_tenure(body["host_id"])
    if tenure is None:
        raise Refused("host_not_current")
    newest = tenure[-1]
    if body["host_trust_gen"] != newest["gen"]:
        raise Refused("host_trust_gen_not_current")
    if not ed_verify(newest["key"], sig, signing_input(body)):
        raise Refused("bad_signature")
    if state.hashes[head["seq"]] != head["hash"]:
        raise Refused("head_mismatch")
    return body, enc_key, ct


def order(body):
    return (body["host_trust_gen"], body["epoch"])


def body_hash(body):
    return sha256(jcs(body).encode()).hex()


def floor_of(body):
    return {"host_trust_gen": body["host_trust_gen"], "epoch": body["epoch"], "body_hash": body_hash(body)}


FUTURE_MS = 300_000  # N3 (a): a copy dated more than this ahead of the custodian's clock


def read_copy(state, reader, floor, wire, now_ms):
    """A custodian's read, in the design's order. `floor` is the reader's
    floor for this host: None, or {host_trust_gen, epoch, body_hash};
    `now_ms` its clock (the larger of its wall clock and its high-water
    mark). Returns (storage key, the new floor)."""
    body, enc_key, ct = check_signed(state, wire)
    if body["custodian"]["device_id"] != reader:
        raise Refused("not_for_this_device")
    if state.standing(reader) != "custodian":
        raise Refused("not_a_custodian", state.standing(reader))
    if body["custodian"]["enc_kid"] != enc_kid(state.members[reader]["enc"]):
        raise Refused("not_for_this_key")
    if sealed_hash(enc_key, ct).hex() != body["sealed_hash"]:
        raise Refused("bad_sealed")
    if body["created_at"] > now_ms + FUTURE_MS:
        raise Refused("created_in_future")
    if floor is not None:
        mine = (floor["host_trust_gen"], floor["epoch"])
        if order(body) < mine:
            raise Refused("stale")
        if order(body) == mine and body_hash(body) != floor["body_hash"]:
            raise Refused("conflict")
    key = hpke_open(KEYS[reader]["enc_secret"], enc_key, ct, seal_info(body))
    if key is None or len(key) != 32:
        raise Refused("open_failed")
    check = key_check(body["account_id"], body["host_id"], body["host_trust_gen"], body["epoch"], body["storage_kid"], key)
    if check.hex() != body["key_check"]:
        raise Refused("key_check_mismatch")
    return key, floor_of(body)


def read_bridged(state, receiver, handing, floor, wire, key, now_ms):
    """The bridge (M6): a copy sealed to `handing`, with the key it handed
    over. Checked as a read, except the custodian named, and the key
    against the host-signed key_check. `not_for_this_key` against the
    handing manager's enc_key, as at a read's step 10, after both custodian
    checks: Atem's reading of "as at a read" (atem_client::custody::bridge),
    for Astation's agreement; no vector reaches it yet."""
    body, enc_key, ct = check_signed(state, wire)
    if body["custodian"]["device_id"] != handing:
        raise Refused("not_for_this_device")
    if state.standing(handing) != "custodian":
        raise Refused("not_a_custodian", f"{handing}: {state.standing(handing)}")
    if state.standing(receiver) != "custodian":
        raise Refused("not_a_custodian", f"{receiver}: {state.standing(receiver)}")
    if body["custodian"]["enc_kid"] != enc_kid(state.members[handing]["enc"]):
        raise Refused("not_for_this_key")
    if sealed_hash(enc_key, ct).hex() != body["sealed_hash"]:
        raise Refused("bad_sealed")
    if body["created_at"] > now_ms + FUTURE_MS:
        raise Refused("created_in_future")
    if floor is not None and order(body) < (floor["host_trust_gen"], floor["epoch"]):
        raise Refused("stale")
    check = key_check(body["account_id"], body["host_id"], body["host_trust_gen"], body["epoch"], body["storage_kid"], key)
    if check.hex() != body["key_check"]:
        raise Refused("key_check_mismatch")
    return floor_of(body)


class Station:
    """The Station's custody slots: one per (host, custodian). No bound on
    a put's epoch (N1): a Station restored from a backup must not pull a
    host's epoch back."""

    def __init__(self):
        self.slots = {}

    def sync(self, state):
        """Deletions at a head: a custodian that stopped being one, a host
        removed, a copy of an older generation (I3)."""
        for key, slot in list(self.slots.items()):
            body = slot["body"]
            tenure = state.host_tenure(body["host_id"])
            if (state.standing(body["custodian"]["device_id"]) != "custodian" or tenure is None
                    or tenure[-1]["gen"] != body["host_trust_gen"]):
                del self.slots[key]

    def put(self, state, link_host, wire):
        """A `custody_put` on the Station link of `link_host` (proved by its
        route). Returns (outcome, the slot's object after). A put that
        doesn't read names no slot, and one for another host names none of
        the link's host: neither answers with a slot's object (Atem's
        reading, atem_client::custody::station, for Astation's agreement;
        no vector's slot is filled there)."""
        self.sync(state)
        slot = None
        try:
            body = parse_object(wire)[0]
            if body["host_id"] != link_host:
                raise Refused("not_this_host")
            slot = self.slots.get((body["host_id"], body["custodian"]["device_id"]))
            try:
                body, enc_key, ct = check_signed(state, wire)
            except Refused as r:
                if r.code == "list_behind":
                    raise Refused("head_unknown")
                raise
            device = body["custodian"]["device_id"]
            if state.standing(device) != "custodian":
                raise Refused("not_a_custodian", state.standing(device))
            if body["custodian"]["enc_kid"] != enc_kid(state.members[device]["enc"]):
                raise Refused("not_for_this_key")
            if sealed_hash(enc_key, ct).hex() != body["sealed_hash"]:
                raise Refused("bad_sealed")
        except Refused as r:
            return r.code, slot
        if slot is not None:
            stored = slot["body"]
            if order(body) < order(stored):
                return "custody_superseded", slot
            if order(body) == order(stored):
                same = all(wire[k] == slot[k] for k in ("sig", "enc", "ct")) and jcs(body) == jcs(stored)
                return ("unchanged" if same else "custody_conflict"), slot
        self.slots[(body["host_id"], body["custodian"]["device_id"])] = wire
        return "stored", wire


def next_epoch(written, gen, verified_epochs=()):
    """N1: one more than the highest of the write log's epochs for this
    generation and the verified copies' epochs."""
    return max([e for (g, e, _, _) in written if g == gen] + list(verified_epochs) + [0]) + 1


def host_judge(state, host, written, held_keys, rotation, outcome, stored, device=None):
    """The host's reading of a put's answer (I1, M2, round 3). `written`:
    its write log, {(gen, epoch, kid, sealed_hash)}; `held_keys`: the
    storage keys it holds, by kid (the current file's while unlocked, and
    `.next`'s during a rotation); `rotation`: (gen, epoch, kid) of the put;
    `device`: the custodian whose slot the put named.
    Only an object that verifies under the host's own newest add_host key
    moves anything, and only one that is provably its own moves the epoch:
    in the write log, or with the key_check of a key it holds. Kids are in
    clear, so naming a held kid proves nothing. Done is for the put's own
    custodian: this rotation's copy for another custodian moves nothing
    (Atem's reading, atem_client::custody::answers, for Astation's
    agreement; every vector's answer names the put's own custodian)."""
    def verified(wire):
        if wire is None:
            return None
        try:
            body, _, _ = check_signed(state, wire)
        except Refused:
            return None
        return body if body["host_id"] == host else None

    def logged(body):
        return (body["host_trust_gen"], body["epoch"], body["storage_kid"], body["sealed_hash"]) in written

    def keyed(body):
        key = held_keys.get(body["storage_kid"])
        return key is not None and key_check(body["account_id"], body["host_id"], body["host_trust_gen"],
                                              body["epoch"], body["storage_kid"], key).hex() == body["key_check"]

    gen, epoch, kid = rotation
    if outcome in ("stored", "unchanged", "custody_conflict", "custody_superseded"):
        body = verified(stored)
        if body is None:
            return {"action": "retry", "why": "the answer's object doesn't verify: nothing moves"}
        # What no honest Station answers moves nothing (Atem's readings, for
        # Astation's agreement): a copy of another generation than the put's,
        # and one below the put (its own copy the log pruned would otherwise
        # read as never written).
        if body["host_trust_gen"] != gen:
            return {"action": "retry", "why": "an answer to another generation's put: nothing moves"}
        if order(body) < (gen, epoch):
            return {"action": "retry", "why": "a copy below the put: no Station answers so"}
        # A held kid with another key_check is a forgery, logged or not.
        if body["storage_kid"] in held_keys and not keyed(body):
            return {"action": "alarm", "why": "forgery: a copy naming a kid the host holds, with another key_check: atem pair verify --again"}
        if order(body) == (gen, epoch) and body["storage_kid"] == kid and logged(body):
            if device is not None and body["custodian"]["device_id"] != device:
                return {"action": "retry", "why": "this rotation's copy for another custodian: nothing moves"}
            return {"action": "done"}
        if not (logged(body) or keyed(body)):
            return {"action": "alarm", "why": "a copy the host never wrote, under its own key: atem pair verify --again"}
        nxt = next_epoch(written, gen, [body["epoch"]])
        if nxt > MAX_SAFE:
            return {"action": "alarm", "why": "the next epoch would pass 2^53-1: atem pair verify --again"}
        return {"action": "next_epoch", "epoch": nxt, "why": "past its write log and the Station's copy, its own"}
    return {"action": "retry", "why": outcome}


# ------------------------------------------------- requests and grants


def unlock_request(*, account=ACCOUNT, device_id=HOST, boot="boot-1", ticket="", e_pub=None, nonce=b"\xbb" * 32, time, kid):
    e_pub = e_pub or x_public(E_SECRET)
    return enc(["atem-unlock-request-v1", account, device_id, boot, ticket, e_pub, nonce, u64(time), kid])


def unlock_info(account, device_id, kid, request_hash):
    return enc(["atem-unlock-info-v1", account, device_id, kid, request_hash])


WINDOW_S = 300


def utc_date(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%d")


def stale_text(host, created_at, now_ms):
    """The stale-key confirmation's facts (round 4): the key's age in days,
    the host, and the date `created_at` + 24 h (the keep-alive lets an
    honest host run a day past its newest copy). The wording is the app's:
    `text` is an example, not byte-normative."""
    days = (now_ms - created_at) // DAY_MS
    date = utc_date(created_at + DAY_MS)
    return {"days": days, "host": host, "date": date,
            "text": f"This storage key of {host} is {days} days old. If {host} was used after {date}, deny and reset it."}


def check_request(state, custodian, held, request, signature, wall_ms, mode="prompt", high_water=0):
    """A custodian's check of an unlock request, before any prompt. `held`
    is the copy it read for the host (its reader's result) or None. `mode`:
    `prompt` (the owner's prompt), `stale` (the owner chose the stale-key
    confirmation), `auto` (auto-unlock). Its clock is the larger of its
    wall clock and its durable high-water mark (N3 (b))."""
    now_ms = max(wall_ms, high_water)
    if state.standing(custodian) != "custodian":
        raise Refused("not_a_custodian", state.standing(custodian))
    fields = dec(request)
    if len(fields) != 9 or fields[0] != b"atem-unlock-request-v1":
        raise Refused("bad_request", "not an unlock request")
    account, device_id = fields[1].decode(), fields[2].decode()
    if held is None or held["body"]["host_id"] != device_id:
        raise Refused("no_custody")
    body = held["body"]
    # Only a copy a read would accept now (Atem's reading, for Astation's
    # agreement: row 3's review, I1): its account and genesis the list's,
    # its host current at the head, at the copy's generation.
    tenure = state.host_tenure(device_id)
    if (body["account_id"] != state.account or body["genesis_hash"] != state.genesis
            or tenure is None or tenure[-1]["gen"] != body["host_trust_gen"]):
        raise Refused("no_custody")
    if not ed_verify(b64u_decode(body["unlock_auth_pub"]), signature, request):
        raise Refused("bad_request", "signature")
    if account != state.account:
        raise Refused("bad_request", "account")
    kid = fields[8].decode()
    if kid != body["storage_kid"]:
        raise Refused("storage_kid_not_current", f"held {body['storage_kid']} at epoch {body['epoch']}")
    time = int.from_bytes(fields[7], "big")
    if abs(time * 1000 - now_ms) > WINDOW_S * 1000:
        raise Refused("time")
    if now_ms - body["created_at"] > W_MS:
        if mode == "stale":
            return {"outcome": "stale_key_prompt", **stale_text(body["host_id"], body["created_at"], now_ms),
                    "confirmations": ["fresh", "stale_key"]}
        raise Refused("copy_too_old")
    if mode == "auto":
        return {"outcome": "auto_release", "confirmations": []}
    return {"outcome": "prompt", "confirmations": ["fresh"]}


RELEASE_MARGIN_MS = 600_000  # the 300 s request window plus the 5-minute allowance


def release_alarm(host, log, body):
    """C1's release log: an alarm when a copy of a higher order was made
    more than 10 minutes before a release of a lower one (round 4: a late
    second custodian, or a skew under 5 minutes, raises none)."""
    for entry in log:
        if order(body) > (entry["host_trust_gen"], entry["epoch"]) and body["created_at"] < entry["released_at"] - RELEASE_MARGIN_MS:
            date = utc_date(body["created_at"])
            return {"alarm": True, "released": entry["storage_kid"],
                    "text": f"A copy of {host}'s disk from before {date} may be open: reset {host} and rotate K."}
    return {"alarm": False}


ENDS_UNLOCK = {"granted", "owner_denied", "expired"}
RECORDED = {"no_custody", "storage_kid_not_current", "not_a_custodian", "time", "bad_request", "copy_too_old"}


def run_unlock(answers):
    """Round 4: only a grant, an owner's denial or expiry ends an unlock
    (the owner's one authenticated decision, Astation #327). Every other
    `denied.code` is recorded, and `atem cred unlock` shows it."""
    recorded = []
    for custodian, code in answers:
        if code in ENDS_UNLOCK:
            return {"ended_by": code, "custodian": custodian, "recorded": recorded}
        assert code in RECORDED, code
        recorded.append({"custodian": custodian, "code": code})
    return {"ended_by": None, "recorded": recorded}


def make_grant(name, *, signer, signer_secret=None, request, key, account=ACCOUNT, device_id=HOST, kid=None,
               request_hash=None, label="atem-unlock-grant-v2", extra=None, sh_override=None, high=False):
    fields = dec(request)
    kid = kid or fields[8].decode()
    rh = request_hash or sha256(request)
    info = unlock_info(fields[1].decode(), fields[2].decode(), fields[8].decode(), sha256(request))
    ikm = fixed_ikm(name)
    enc_key, ct = hpke_seal(fields[5], info, key, ikm)
    sh = sh_override or sealed_hash(enc_key, ct)
    if label == "atem-unlock-grant-v1":
        statement = enc([label, account, u64(1), device_id, kid, rh, sh])
    else:
        statement = enc([label, account, signer, device_id, kid, rh, sh] + (extra or []))
    secret = signer_secret or KEYS[signer]["auth_secret"]
    sig = p256_sign(secret, statement)
    if high:
        sig = high_s(sig)
    wire = {"grant": {"statement": b64(statement), "signature": b64(sig)}, "encapped_key": b64(enc_key), "ciphertext": b64(ct)}
    return wire, {"statement": statement.hex(), "signature": sig.hex(), "info": info.hex(), "ikm_e": ikm.hex(),
                  "encapped_key": enc_key.hex(), "ciphertext": ct.hex(), "sealed_hash": sealed_hash(enc_key, ct).hex()}


def accept_grant(state, request, wire, home_sign_pub=None):
    """The host's check of an unlock grant, in the design's order, at its
    committed head (`state`), or, on a host with no list pinned, the home
    branch (I4): the signature against the home's pinned astation_sign_pub.
    Then the open with E. Returns the storage key."""
    statement = base64.b64decode(wire["grant"]["statement"], validate=True)
    signature = base64.b64decode(wire["grant"]["signature"], validate=True)
    fields = dec(statement)
    if not fields or fields[0] != b"atem-unlock-grant-v2" or len(fields) != 7:
        raise Refused("malformed")
    try:
        account, signer, device_id, kid = (f.decode("utf-8") for f in fields[1:5])
    except UnicodeDecodeError:
        raise Refused("malformed")
    # `device_id` is a host's own id (Atem's reading, for Astation's
    # agreement: row 3's review, I2): a host verified before device lists may
    # keep a non-ASCII atem_id; step 4 requires it to be the host's own.
    if not ID_RE.fullmatch(signer) or not own_id_ok(device_id) or not KID_RE.fullmatch(kid):
        raise Refused("malformed")
    if len(fields[5]) != 32 or len(fields[6]) != 32:
        raise Refused("malformed")
    if state is None:
        if not p256_verify(home_sign_pub, signature, statement):
            raise Refused("bad_signature")
        expected_account = ACCOUNT
    else:
        standing = state.standing(signer)
        if standing == "absent":
            raise Refused("signer_unknown")
        if standing == "not_p256":
            raise Refused("signer_not_p256")
        if standing != "custodian":
            raise Refused("signer_not_custodian", standing)
        if not p256_verify(state.members[signer]["pub"], signature, statement):
            raise Refused("bad_signature")
        expected_account = state.account
    req = dec(request)
    if account != expected_account or device_id != HOST:
        raise Refused("mismatch", "account or device")
    if fields[5] != sha256(request):
        raise Refused("mismatch", "request_hash")
    if kid != req[8].decode():
        raise Refused("mismatch", "storage_kid")
    enc_key = base64.b64decode(wire["encapped_key"], validate=True)
    ct = base64.b64decode(wire["ciphertext"], validate=True)
    if sealed_hash(enc_key, ct) != fields[6]:
        raise Refused("mismatch", "sealed_hash")
    key = hpke_open(E_SECRET, enc_key, ct, unlock_info(account, device_id, kid, fields[5]))
    if key is None or len(key) != 32:
        raise Refused("open_failed")
    return key


# ------------------------------------------------- unlock_requested hints (I5)

PUSH_LABEL = "atem-push-hint-v1"
PUSH_SEAL = "atem-push-seal-v1"
UNLOCK_KIND = "unlock_requested"
UNLOCK_HINT_MS = 300_000


def unlock_hint_info(body, device_id, kid):
    return enc([PUSH_SEAL, body["account_id"], bytes.fromhex(body["genesis_hash"]), body["host_id"],
                u64(body["host_trust_gen"]), UNLOCK_KIND, body["unlock_id"], u64(body["created_at"]),
                u64(body["expires_at"]), device_id, kid])


def unlock_hints(name, *, unlock_id, created_at, request_hash, recipients, resolved_reason, resolved_at):
    base = {"type": "atem-push-hint", "v": 1, "kind": UNLOCK_KIND, "account_id": ACCOUNT, "genesis_hash": GENESIS,
            "host_id": HOST, "host_trust_gen": 1, "unlock_id": unlock_id, "created_at": created_at,
            "expires_at": created_at + UNLOCK_HINT_MS}
    plain = jcs({"request_hash": request_hash.hex()}).encode()
    out = []
    for device in recipients:
        body = dict(base, state="open")
        kid = enc_kid(KEYS[device]["enc_pub"])
        body["recipient"] = {"device_id": device, "enc_kid": kid}
        info = unlock_hint_info(body, device, kid)
        ikm = fixed_ikm(f"{name}-{device}")
        enc_key, ct = hpke_seal(KEYS[device]["enc_pub"], info, plain, ikm)
        body["sealed_hash"] = sealed_hash(enc_key, ct).hex()
        si = enc([PUSH_LABEL, jcs(body)])
        sig = ed_sign(KEYS["host-a"]["host_secret"], si)
        assert hpke_open(KEYS[device]["enc_secret"], enc_key, ct, info) == plain
        out.append({"object": {"body": body, "sig": b64u(sig), "enc": b64u(enc_key), "ct": b64u(ct)},
                    "details": {"info": info.hex(), "ikm_e": ikm.hex(), "plain_jcs": plain.decode(), "signing_input": si.hex()}})
    resolved = dict(base, state="resolved", reason=resolved_reason, resolved_at=resolved_at)
    si = enc([PUSH_LABEL, jcs(resolved)])
    out.append({"object": {"body": resolved, "sig": b64u(ed_sign(KEYS["host-a"]["host_secret"], si))},
                "details": {"signing_input": si.hex()}})
    return out


# ------------------------------------------------------------ the vectors

LEGACY_KID = "0a1b2c3d"  # the kid the home Astation held before #234 (step 2a's old kid)
STORAGE = {
    # host-a, generation 1, by epoch; epoch 1's key is step 2a's new storage key 32 x ee
    1: ("4e5f6a7b", b"\xee" * 32),
    2: ("5c6d7e8f", b"\xf2" * 32),
    3: ("6d7e8f90", b"\xf3" * 32),
}
GEN2 = ("7e8f90a1", b"\xf4" * 32)  # host-a verified again: generation 2, epoch 1 (keys kept)
RESET = ("8f90a1b2", b"\xf5" * 32)  # host-a reset instead: generation 2, epoch 1, fresh keys
CONFLICT = ("90a1b2c3", b"\xf6" * 32)  # a second epoch-1 key (a host bug)
RESTORED = ("a1b2c3d4", b"\xf7" * 32)  # epoch 2 again, from a cred/state.json restored from a backup
FORGED = ("b2c3d4e5", b"\xf8" * 32)  # epoch 4 by someone holding host-a's host_channel_key
HONEST4 = ("c3d4e5f6", b"\xf9" * 32)  # host-a's own epoch 4
GARBAGE = b"\x0d" * 32  # a forger's key under the current file's kid
OWN_MAX = ("f0e1d2c3", b"\xfb" * 32)  # a copy of host-a's own at epoch 2^53-1 (the overflow case)
HOST_B = ("e5f6a7b8", b"\xb1" * 32)  # host-b's first key
HOST_B_UNLOCK_SEED = b"\x35" * 32
CREATED = {1: 1793264000000, 2: 1793264100000, 3: 1793264200000, 4: 1793264300000}
READ_NOW = 1793264500000  # every read's custodian clock (after every copy's created_at)
GENESIS = None


def build():
    global GENESIS
    self_check()
    genesis, entries = chain()
    GENESIS = genesis
    states = replay(genesis, entries)
    heads = {str(s): states[s].head() for s in sorted(states)}
    H = lambda seq: states[seq].head()  # noqa: E731

    objects = {}

    def obj(name, note, **kw):
        wire, details = make_object(name, **kw)
        objects[name] = {"name": name, "note": note, "object": wire, "details": details}
        return wire

    def e(n, **kw):
        return dict(epoch=n, kid=STORAGE[n][0], prev=(LEGACY_KID if n == 1 else STORAGE[n - 1][0]),
                    created_at=CREATED[n], storage_key=STORAGE[n][1], **kw)

    # Valid copies: one per step of a host's life.
    e1_mac = obj("e1-dev-mac", "epoch 1, the first custody rotation after #234 (from the key the home Astation held, prev 0a1b2c3d), to dev-mac at head 6", head=H(6), **e(1))
    e1_phone = obj("e1-dev-phone", "epoch 1 to dev-phone, the other custodian at head 6", custodian="dev-phone", head=H(6), **e(1))
    e2_mac = obj("e2-dev-mac", "epoch 2, the rotation at the next unlock, at head 7 (dev-desk, an Ed25519 manager, isn't a custodian, so no copy goes to it)", head=H(7), **e(2))
    obj("e2-dev-phone", "epoch 2 to dev-phone", custodian="dev-phone", head=H(7), **e(2))
    e3_mac = obj("e3-dev-mac", "epoch 3, the rotation at once when dev-phone lost manage (head 8): dev-mac alone", head=H(8), **e(3))
    g2_mac = obj("g2e1-dev-mac", "generation 2 (`atem pair verify --again` at head 9: a new host_channel_key and a new unlock-auth key, the device keys kept): epochs start again at 1, prev the kid of epoch 3",
                 host_key="host-a-gen-2", gen=2, epoch=1, kid=GEN2[0], prev=STORAGE[3][0], created_at=CREATED[4], head=H(9), storage_key=GEN2[1],
                 unlock_seed=AGAIN_UNLOCK_AUTH_SEED)
    obj("reset-dev-mac", "the alternative history where host-a was reset (fresh keys, a new unlock-auth key): generation 2, epoch 1, no prev",
        host_key="host-a-gen-2", gen=2, epoch=1, kid=RESET[0], created_at=1793264400000, head=H(9), storage_key=RESET[1], unlock_seed=RESET_UNLOCK_AUTH_SEED)
    obj("hostb-e1-dev-mac", "host-b's first copy to dev-mac, sealed at head 12 where dev-mac paired it",
        host="host-b", host_key="host-b", epoch=1, kid=HOST_B[0], created_at=CREATED[4], head=H(12), storage_key=HOST_B[1], unlock_seed=HOST_B_UNLOCK_SEED)
    obj("hostb-e1-dev-phone", "host-b's first copy to dev-phone (a custodian again since head 11), sealed at head 12",
        host="host-b", host_key="host-b", custodian="dev-phone", epoch=1, kid=HOST_B[0], created_at=CREATED[4], head=H(12), storage_key=HOST_B[1], unlock_seed=HOST_B_UNLOCK_SEED)

    # Copies the host's reading of answers uses (I1).
    w, d = make_object("e2-dev-mac-again", head=H(7), **e(2))
    objects["e2-dev-mac-again"] = {"name": "e2-dev-mac-again", "note": "epoch 2 to dev-mac sealed again (another ephemeral): the same rotation, other bytes", "object": w, "details": d}
    obj("restored-e2-dev-mac", "epoch 2 again with a new kid: the host's cred/state.json came back from a backup taken after epoch 1",
        epoch=2, kid=RESTORED[0], prev=STORAGE[1][0], created_at=CREATED[3] + 50_000, head=H(8), storage_key=RESTORED[1])
    obj("forged-e4-dev-mac", "epoch 4 signed with host-a's host_channel_key by someone holding an image of the host's disk: a copy the host never wrote",
        epoch=4, kid=FORGED[0], prev=STORAGE[3][0], created_at=CREATED[4], head=H(8), storage_key=FORGED[1])
    obj("forged-max-current-kid", "a forgery by an image holder: the current file's kid (epoch 3's), a garbage key, epoch 2^53-1",
        epoch=MAX_SAFE, kid=STORAGE[3][0], prev=STORAGE[2][0], created_at=CREATED[4], head=H(8), storage_key=GARBAGE)
    obj("own-max-dev-mac", "a copy host-a wrote itself at epoch 2^53-1 (in its write log)",
        epoch=MAX_SAFE, kid=OWN_MAX[0], prev=STORAGE[1][0], created_at=CREATED[4], head=H(8), storage_key=OWN_MAX[1])
    obj("honest-e4-dev-mac", "host-a's own epoch 4", epoch=4, kid=HONEST4[0], prev=STORAGE[3][0], created_at=CREATED[4] + 1000, head=H(8), storage_key=HONEST4[1])
    obj("e1-future-at-bound", "epoch 1 dated exactly 5 minutes ahead of the custodian's clock", head=H(6),
        epoch=1, kid=STORAGE[1][0], prev=LEGACY_KID, created_at=READ_NOW + FUTURE_MS, storage_key=STORAGE[1][1])
    obj("e1-future", "epoch 1 dated 5 minutes and 1 ms ahead of the custodian's clock (a host clock ahead)", head=H(6),
        epoch=1, kid=STORAGE[1][0], prev=LEGACY_KID, created_at=READ_NOW + FUTURE_MS + 1, storage_key=STORAGE[1][1])

    # Refused copies, each validly signed by host-a unless the case is the signature.
    obj("e1-conflict", "a second epoch-1 copy to dev-mac with another kid (a host bug): same order, other bytes",
        epoch=1, kid=CONFLICT[0], prev=LEGACY_KID, created_at=CREATED[1], head=H(6), storage_key=CONFLICT[1])
    obj("ipad-head-4", "a copy to dev-ipad sealed at head 4, when it was a custodian (removed at 6)", custodian="dev-ipad", head=H(4), **e(1))
    obj("dev-desk-copy", "a copy to dev-desk, an Ed25519 manager", custodian="dev-desk", head=H(7), **e(2))
    obj("other-enc-kid", "to dev-phone, sealed to dev-mac's enc_key (its enc_kid)", custodian="dev-phone", enc_pub=KEYS["dev-mac"]["enc_pub"], head=H(6), **e(1))
    obj("signed-by-host-evil", "host-a's copy signed by another host's key (host-evil)", host_key="host-evil", head=H(6), **e(1))
    obj("gen-1-body-gen-2-key", "a generation-1 body signed with the generation-2 key", host_key="host-a-gen-2", head=H(7), **e(2))
    obj("edited-after-signing", "epoch 1 edited to epoch 9 after the host signed", head=H(6),
        mutate_after=lambda w: w["body"].__setitem__("epoch", 9), **e(1))
    obj("push-hint-label", "signed under atem-push-hint-v1 instead of atem-custody-v1", label="atem-push-hint-v1", head=H(6), **e(1))
    obj("other-account", "account_id acct-test-2 (validly signed)", account="acct-test-2", head=H(6), **e(1))
    obj("head-7", "e2's copy signed at head 7, read by a reader at head 6", head=H(7), **e(2))
    obj("head-other-hash", "signed_at_head seq 6 with another hash (a forked list)", head={"seq": 6, "hash": "ab" * 32}, **e(1))
    obj("sealed-hash-other", "a sealed part other than the one the body's sealed_hash names (ct of e1-dev-phone)", head=H(6),
        mutate_after=lambda w: w.__setitem__("ct", objects["e1-dev-phone"]["object"]["ct"]), **e(1))
    obj("tampered-aad", "sealed with AAD \"atem\" (the AAD is empty): the open fails", head=H(6), aad=b"atem", **e(1))
    obj("other-info", "an epoch-2 body whose seal was made under the epoch-1 copy's info (the host signed it): the open fails",
        head=H(7), info_from=e1_mac["body"], **e(2))
    obj("key-check-other", "key_check over another key than the one sealed (the host signed it)", head=H(6), check_key=b"\x00" * 32, **e(1))
    obj("plaintext-31", "the seal's plaintext is 31 bytes (ct 47): malformed before anything is opened", head=H(6),
        plaintext=STORAGE[1][1][:31], **e(1))

    def malformed(name, note, edit):
        w = copy.deepcopy(e1_mac)
        edit(w)
        objects[name] = {"name": name, "note": note, "object": w, "details": {}}

    malformed("unknown-field", "an extra body field", lambda w: w["body"].__setitem__("note", "x"))
    malformed("missing-epoch", "no epoch", lambda w: w["body"].pop("epoch"))
    malformed("missing-key-check", "no key_check", lambda w: w["body"].pop("key_check"))
    malformed("type", "type atem-push-hint", lambda w: w["body"].__setitem__("type", "atem-push-hint"))
    malformed("v2", "v 2", lambda w: w["body"].__setitem__("v", 2))
    malformed("upper-kid", "storage_kid in upper case", lambda w: w["body"].__setitem__("storage_kid", "4E5F6A7B"))
    malformed("prev-equals-kid", "prev_storage_kid equal to storage_kid", lambda w: w["body"].__setitem__("prev_storage_kid", STORAGE[1][0]))
    malformed("epoch-0", "epoch 0", lambda w: w["body"].__setitem__("epoch", 0))
    malformed("gen-0", "host_trust_gen 0", lambda w: w["body"].__setitem__("host_trust_gen", 0))
    malformed("created-negative", "created_at -1", lambda w: w["body"].__setitem__("created_at", -1))
    malformed("unlock-auth-31", "unlock_auth_pub of 31 bytes", lambda w: w["body"].__setitem__("unlock_auth_pub", b64u(b"\x01" * 31)))
    malformed("enc-kid-15", "custodian.enc_kid of 15 characters", lambda w: w["body"]["custodian"].__setitem__("enc_kid", w["body"]["custodian"]["enc_kid"][:15]))
    malformed("head-seq-0", "signed_at_head.seq 0", lambda w: w["body"]["signed_at_head"].__setitem__("seq", 0))
    malformed("enc-31", "enc of 31 bytes", lambda w: w.__setitem__("enc", b64u(b64u_decode(w["enc"])[:31])))
    malformed("beside-body", "a field beside body", lambda w: w.__setitem__("kit_sig", w["sig"]))
    malformed("epoch-too-big", "epoch 2^53 (beyond strict I-JSON)", lambda w: w["body"].__setitem__("epoch", 2**53))

    def ref(name):
        return objects[name]["object"]

    name_of = {id(o["object"]): n for n, o in objects.items()}

    # ---- reads: (name, reader, head, floor, object, expected code, note)
    F = lambda o: floor_of(o["body"])  # noqa: E731
    read_cases = [
        ("first-read", "dev-mac", 6, None, "e1-dev-mac", "accepted", "a custodian's first copy of the host: no floor yet"),
        ("phone-first-read", "dev-phone", 6, None, "e1-dev-phone", "accepted", ""),
        ("same-copy-again", "dev-mac", 6, F(e1_mac), "e1-dev-mac", "accepted", "the copy at the floor, identical: idempotent"),
        ("next-epoch", "dev-mac", 7, F(e1_mac), "e2-dev-mac", "accepted", "epoch 2 over a floor at epoch 1"),
        ("demotion-rotation", "dev-mac", 8, F(e2_mac), "e3-dev-mac", "accepted", ""),
        ("generation-2", "dev-mac", 9, F(e3_mac), "g2e1-dev-mac", "accepted", "generation 2 at epoch 1 orders after generation 1 at epoch 3"),
        ("reset-generation-2", "dev-mac", 9, F(e3_mac), "reset-dev-mac", "accepted", "a reset's generation 2, epoch 1"),
        ("host-b-first", "dev-phone", 12, None, "hostb-e1-dev-phone", "accepted", "a host paired at 12, read at 12"),
        ("gen-1-copy-after-reverify", "dev-mac", 9, F(e2_mac), "e3-dev-mac", "host_trust_gen_not_current",
         "I3: only the host's newest generation serves; this is what makes \"Reset (start over)\" hold"),
        ("older-generation", "dev-mac", 9, F(g2_mac), "e3-dev-mac", "host_trust_gen_not_current", "refused by its generation before the floor"),
        ("older-epoch", "dev-mac", 7, F(e2_mac), "e1-dev-mac", "stale", "epoch 1 under a floor at epoch 2: an older copy the Station served again"),
        ("same-epoch-other-bytes", "dev-mac", 6, F(e1_mac), "e1-conflict", "conflict", ""),
        ("for-another-custodian", "dev-phone", 6, None, "e1-dev-mac", "not_for_this_device", "dev-phone reads dev-mac's copy"),
        ("demoted-reader", "dev-phone", 8, F(e1_phone), "e2-dev-phone", "not_a_custodian", "dev-phone lost manage at 8"),
        ("removed-reader", "dev-ipad", 6, None, "ipad-head-4", "not_a_custodian", "dev-ipad was removed at 6"),
        ("ed25519-manager", "dev-desk", 7, None, "dev-desk-copy", "not_a_custodian", "dev-desk holds manage with an Ed25519 auth_key"),
        ("other-enc-kid", "dev-phone", 6, None, "other-enc-kid", "not_for_this_key", ""),
        ("host-removed", "dev-mac", 10, F(e2_mac), "g2e1-dev-mac", "host_not_current", "host-a removed at 10"),
        ("wrong-signer", "dev-mac", 6, None, "signed-by-host-evil", "bad_signature", "host-evil's key, not host-a's"),
        ("generation-key-mismatch", "dev-mac", 7, None, "gen-1-body-gen-2-key", "bad_signature", "a generation-1 body verifies only with generation 1's host_key"),
        ("edited", "dev-mac", 6, None, "edited-after-signing", "bad_signature", ""),
        ("other-label", "dev-mac", 6, None, "push-hint-label", "bad_signature", ""),
        ("other-account", "dev-mac", 6, None, "other-account", "binding", ""),
        ("list-behind", "dev-mac", 6, None, "head-7", "list_behind", "the reader fetches its list, then reads again"),
        ("new-host-list-behind", "dev-phone", 11, None, "hostb-e1-dev-phone", "list_behind",
         "I2: dev-mac paired host-b at 12 while dev-phone is at 11; host-b is unknown at 11, so the head is checked before the host"),
        ("head-mismatch", "dev-mac", 6, None, "head-other-hash", "head_mismatch", ""),
        ("bad-sealed", "dev-mac", 6, None, "sealed-hash-other", "bad_sealed", ""),
        ("tampered-aad", "dev-mac", 6, None, "tampered-aad", "open_failed", "the reader opens with an empty AAD"),
        ("seal-under-another-info", "dev-mac", 7, None, "other-info", "open_failed", "the info binds every body field but type, v, key_check, signed_at_head and sealed_hash"),
        ("key-check-other", "dev-mac", 6, None, "key-check-other", "key_check_mismatch", ""),
        ("future-at-bound", "dev-mac", 6, None, "e1-future-at-bound", "accepted", "N3 (a): exactly 5 minutes ahead of the custodian's clock still reads"),
        ("future", "dev-mac", 6, None, "e1-future", "created_in_future", "N3 (a): more than 5 minutes ahead: a host clock ahead, or a forger's date"),
        ("after-a-restored-station", "dev-mac", 8, F(e3_mac), "honest-e4-dev-mac", "accepted",
         "N1: the Station came back from a backup holding epoch 1; the host wrote epoch 4 from its own write log, above every custodian's floor"),
        ("plaintext-31", "dev-mac", 6, None, "plaintext-31", "malformed", ""),
    ] + [(f"malformed-{n}", "dev-mac", 6, None, n, "malformed", "") for n in (
        "unknown-field", "missing-epoch", "missing-key-check", "type", "v2", "upper-kid", "prev-equals-kid", "epoch-0",
        "gen-0", "created-negative", "unlock-auth-31", "enc-kid-15", "head-seq-0", "enc-31", "beside-body", "epoch-too-big")]

    reads = []
    for name, reader, head, floor, object_name, expected, note in read_cases:
        o = ref(object_name)
        try:
            key, new_floor = read_copy(states[head], reader, floor, o, READ_NOW)
            outcome = {"outcome": "accepted", "storage_key": key.hex(), "floor_after": new_floor}
        except Refused as r:
            outcome = {"outcome": r.code}
            if floor is not None:
                outcome["floor_after"] = floor
        assert outcome["outcome"] == expected, f"read {name}: {outcome['outcome']} != {expected}"
        case = {"name": name, "reader": reader, "head": head, "floor": floor, "custodian_now": READ_NOW, "object": object_name, "expect": outcome}
        if note:
            case["note"] = note
        reads.append(case)

    # ---- the bridge (M6): a copy handed to a manager the host never sealed to
    bridges = []
    for name, receiver, handing, head, object_name, key, expected, note in [
        ("bridge", "dev-newmac", "dev-mac", 13, "hostb-e1-dev-mac", HOST_B[1], "accepted",
         "dev-newmac, promoted at 13 while host-b is locked, gets dev-mac's copy and key"),
        ("bridge-wrong-key", "dev-newmac", "dev-mac", 13, "hostb-e1-dev-mac", b"\x00" * 32, "key_check_mismatch", ""),
        ("bridge-not-the-handers-copy", "dev-newmac", "dev-phone", 13, "hostb-e1-dev-mac", HOST_B[1], "not_for_this_device",
         "dev-phone hands over a copy sealed to dev-mac"),
        ("bridge-before-promotion", "dev-newmac", "dev-mac", 12, "hostb-e1-dev-mac", HOST_B[1], "not_a_custodian",
         "at 12 dev-newmac isn't a member yet"),
    ]:
        try:
            got = {"outcome": "accepted", "floor_after": read_bridged(states[head], receiver, handing, None, ref(object_name), key, READ_NOW)}
        except Refused as r:
            got = {"outcome": r.code}
        assert got["outcome"] == expected, f"bridge {name}: {got} != {expected}"
        bridges.append({"name": name, "receiver": receiver, "handing": handing, "head": head, "object": object_name,
                        "storage_key": key.hex(), "note": note, "expect": got})

    # ---- the Station: puts in sequence, each sequence on its own Station
    station_seqs = []

    def station_seq(name, note, steps):
        station = Station()
        out = []
        for head, object_name, link_host, expected in steps:
            o = ref(object_name)
            link_host = link_host or o["body"]["host_id"]
            outcome, stored = station.put(states[head], link_host, o)
            assert outcome == expected, f"station {name} {object_name}: {outcome} != {expected}"
            step = {"head": head, "put": object_name, "link_host": link_host,
                    "expect": {"outcome": outcome, "stored": None if stored is None else name_of[id(stored)]}}
            out.append(step)
        station_seqs.append({"name": name, "note": note, "steps": out})

    station_seq("dev-mac-slot", "one slot (host-a, dev-mac) through the host's life", [
        (6, "e1-dev-mac", None, "stored"),
        (6, "e1-dev-mac", None, "unchanged"),
        (6, "e1-conflict", None, "custody_conflict"),
        (7, "e2-dev-mac", None, "stored"),
        (7, "e1-dev-mac", None, "custody_superseded"),
        (8, "e3-dev-mac", None, "stored"),
        (9, "e3-dev-mac", None, "host_trust_gen_not_current"),
        (9, "g2e1-dev-mac", None, "stored"),
        (9, "reset-dev-mac", None, "custody_conflict"),
        (10, "g2e1-dev-mac", None, "host_not_current"),
    ])
    station_seq("dev-phone-slot", "dev-phone's slot: dropped when it loses manage", [
        (6, "e1-dev-phone", None, "stored"),
        (7, "e2-dev-phone", None, "stored"),
        (8, "e2-dev-phone", None, "not_a_custodian"),
    ])
    station_seq("restored-station", "N1: a Station restored from a backup holds epoch 1 only; the host's epoch 4, from its write log, is stored (no bound on a put's epoch)", [
        (6, "e1-dev-mac", None, "stored"),
        (8, "honest-e4-dev-mac", None, "stored"),
    ])
    station_seq("reset-after-reverify", "a newer generation's add_host drops the older generation's copies; its epoch 1 is stored", [
        (8, "e1-dev-mac", None, "stored"),
        (8, "e2-dev-mac", None, "stored"),
        (8, "e3-dev-mac", None, "stored"),
        (9, "reset-dev-mac", None, "stored"),
    ])
    station_seq("host-b", "a new host's first puts", [
        (12, "hostb-e1-dev-mac", None, "stored"),
        (12, "hostb-e1-dev-phone", None, "stored"),
    ])
    station_seq("refusals", "puts the Station refuses, each on an empty slot", [
        (6, "e1-dev-mac", "host-b", "not_this_host"),
        (6, "ipad-head-4", None, "not_a_custodian"),
        (7, "dev-desk-copy", None, "not_a_custodian"),
        (6, "other-enc-kid", None, "not_for_this_key"),
        (6, "signed-by-host-evil", None, "bad_signature"),
        (6, "edited-after-signing", None, "bad_signature"),
        (6, "other-account", None, "binding"),
        (6, "head-7", None, "head_unknown"),
        (11, "hostb-e1-dev-phone", None, "head_unknown"),
        (6, "head-other-hash", None, "head_mismatch"),
        (6, "sealed-hash-other", None, "bad_sealed"),
        (6, "unknown-field", None, "malformed"),
        (6, "plaintext-31", None, "malformed"),
    ])
    station_seq("opaque-seal", "the Station can't open a copy: a seal made with another AAD, or a key_check over another key, is stored, and its custodian refuses it", [
        (6, "tampered-aad", None, "stored"),
    ])
    station_seq("refusal-with-the-slots-copy", "a refusal answers with the slot's copy (here e2-dev-mac, signed at seq 7, put at 6: head_unknown, the slot holding e1-dev-mac); a put for another host names no slot of the link's host, so it answers none, whatever that slot holds (Atem's reading, for Astation's agreement)", [
        (6, "e1-dev-mac", None, "stored"),
        (6, "e2-dev-mac", None, "head_unknown"),
        (6, "e1-dev-mac", "host-b", "not_this_host"),
    ])

    keeps = []
    for object_name in ("e1-dev-phone", "e2-dev-phone", "e3-dev-mac", "g2e1-dev-mac", "hostb-e1-dev-phone"):
        kept = {}
        for seq in range(6, 14):
            st = Station()
            st.slots[("x", "y")] = ref(object_name)
            st.sync(states[seq])
            kept[str(seq)] = bool(st.slots)
        keeps.append({"copy": object_name, "kept_at": kept})

    # ---- the host's reading of answers (I1, M2)
    def logged(*names):
        out = []
        for n in names:
            b = ref(n)["body"]
            out.append({"object": n, "host_trust_gen": b["host_trust_gen"], "epoch": b["epoch"], "storage_kid": b["storage_kid"], "sealed_hash": b["sealed_hash"]})
        return out

    host_answers = []

    def host_case(name, note, *, head, before, put, written, held, answer=None):
        station = Station()
        for n in before:
            outcome, _ = station.put(states[head], ref(n)["body"]["host_id"], ref(n))
            assert outcome == "stored", (name, n, outcome)
        if answer is None:
            outcome, stored = station.put(states[head], ref(put)["body"]["host_id"], ref(put))
        else:
            outcome, stored = answer
        b = ref(put)["body"]
        log = logged(*written)
        verdict = host_judge(states[head], b["host_id"],
                             {(x["host_trust_gen"], x["epoch"], x["storage_kid"], x["sealed_hash"]) for x in log},
                             dict(held), (b["host_trust_gen"], b["epoch"], b["storage_kid"]), outcome, stored,
                             b["custodian"]["device_id"])
        host_answers.append({
            "name": name, "note": note, "head": head, "station_before": list(before), "put": put,
            "answer": {"outcome": outcome, "stored": None if stored is None else name_of[id(stored)]},
            "write_log": log, "held_keys": {k: v.hex() for k, v in sorted(held)}, "expect": verdict,
        })
        return verdict

    assert host_case("stored", "its own copy comes back stored", head=7, before=["e1-dev-mac"], put="e2-dev-mac",
                     written=["e1-dev-mac", "e2-dev-mac"], held=[STORAGE[1], STORAGE[2]])["action"] == "done"
    assert host_case("unchanged", "a retry of the same bytes", head=7, before=["e1-dev-mac", "e2-dev-mac"], put="e2-dev-mac",
                     written=["e1-dev-mac", "e2-dev-mac"], held=[STORAGE[1], STORAGE[2]])["action"] == "done"
    assert host_case("resealed", "the same rotation sealed again after a lost answer: custody_conflict naming the host's own copy of this kid",
                     head=7, before=["e1-dev-mac", "e2-dev-mac"], put="e2-dev-mac-again",
                     written=["e1-dev-mac", "e2-dev-mac", "e2-dev-mac-again"], held=[STORAGE[1], STORAGE[2]])["action"] == "done"
    assert host_case("restored-state", "cred/state.json restored from a backup: the Station's copy is epoch 3, which the log lost but whose kid is the current file's",
                     head=8, before=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac"], put="restored-e2-dev-mac",
                     written=["e1-dev-mac", "restored-e2-dev-mac"], held=[STORAGE[3], RESTORED])["action"] == "next_epoch"
    assert host_case("foreign-copy", "a copy the host never wrote, signed with its own key: its host_channel_key leaked",
                     head=8, before=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac", "forged-e4-dev-mac"], put="honest-e4-dev-mac",
                     written=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac", "honest-e4-dev-mac"], held=[STORAGE[3], HONEST4])["action"] == "alarm"
    assert host_case("unverified-answer", "a 409 whose object doesn't verify under the host's key: nothing moves",
                     head=6, before=[], put="e1-dev-mac", written=["e1-dev-mac"], held=[STORAGE[1]],
                     answer=("custody_superseded", ref("signed-by-host-evil")))["action"] == "retry"
    assert host_case("restored-station", "N1: the Station came back from a backup holding epoch 1; the host's write log says epoch 3, so it puts epoch 4, which is stored",
                     head=8, before=["e1-dev-mac"], put="honest-e4-dev-mac",
                     written=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac", "honest-e4-dev-mac"], held=[STORAGE[3], HONEST4])["action"] == "done"
    assert host_case("forged-current-kid", "a copy naming the current file's kid at epoch 2^53-1, with a key_check over another key: a forgery, not the host's own",
                     head=8, before=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac", "forged-max-current-kid"], put="honest-e4-dev-mac",
                     written=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac", "honest-e4-dev-mac"], held=[STORAGE[3], HONEST4])["action"] == "alarm"
    assert host_case("epoch-overflow", "the host's own copy at epoch 2^53-1: its next epoch would pass 2^53-1",
                     head=8, before=["e1-dev-mac", "own-max-dev-mac"], put="honest-e4-dev-mac",
                     written=["e1-dev-mac", "own-max-dev-mac", "honest-e4-dev-mac"], held=[STORAGE[1], HONEST4])["action"] == "alarm"
    # Answers no honest Station gives (Atem's readings, for Astation's
    # agreement; host-side, no wire change).
    assert host_case("other-custodian", "Atem's reading, for Astation's agreement: this rotation's copy for another custodian (dev-phone's, logged) answering dev-mac's put: no answer about dev-mac's slot, nothing moves",
                     head=7, before=[], put="e2-dev-mac", written=["e1-dev-mac", "e2-dev-mac", "e2-dev-phone"],
                     held=[STORAGE[1], STORAGE[2]], answer=("unchanged", ref("e2-dev-phone")))["action"] == "retry"
    assert host_case("refusal-with-a-forgery", "Atem's reading, for Astation's agreement: a refusal moves nothing, whatever stored it carries: here a copy the host never wrote, which under an order outcome raises the alarm",
                     head=8, before=[], put="honest-e4-dev-mac", written=["e1-dev-mac", "e2-dev-mac", "e3-dev-mac", "honest-e4-dev-mac"],
                     held=[STORAGE[3], HONEST4], answer=("bad_sealed", ref("forged-e4-dev-mac")))["action"] == "retry"
    assert host_case("below-the-put", "Atem's reading, for Astation's agreement: the host's own epoch-1 copy answering its epoch-4 put, the log pruned to epochs 3 and 4 (plan ruling O1): no Station answers below the put, so nothing moves (read as before, it would be never written: a false alarm at a Station's will)",
                     head=8, before=[], put="honest-e4-dev-mac", written=["e3-dev-mac", "honest-e4-dev-mac"],
                     held=[STORAGE[3], HONEST4], answer=("stored", ref("e1-dev-mac")))["action"] == "retry"
    assert host_case("another-generations-put", "Atem's reading, for Astation's agreement: generation 1's epoch-3 put answered after generation 2 committed (head 9), with the host's own generation-2 copy: no epoch is computed across generations, nothing moves",
                     head=9, before=[], put="e3-dev-mac", written=["e3-dev-mac", "g2e1-dev-mac"],
                     held=[STORAGE[3], GEN2], answer=("stored", ref("g2e1-dev-mac")))["action"] == "retry"
    assert next_epoch({(1, 1, "k", "h"), (1, 3, "k3", "h3")}, 1, [1]) == 4

    # ---- unlock requests and a custodian's check
    req_now = 1793264150
    requests = {}

    def request(name, note, seed=UNLOCK_AUTH_SEED, **kw):
        r = unlock_request(time=kw.pop("time", req_now), **kw)
        sig = ed_sign(seed, r)
        requests[name] = {"name": name, "note": note, "statement": r.hex(), "signature": sig.hex(), "request_hash": sha256(r).hex()}
        return r, sig

    r2, _ = request("for-epoch-2", "host-a asks for epoch 2's kid", kid=STORAGE[2][0])
    r1, _ = request("for-epoch-1", "an old disk copy asks for epoch 1's kid", kid=STORAGE[1][0])
    request("other-signer", "signed by an unlock-auth key the copy doesn't name", seed=RESET_UNLOCK_AUTH_SEED, kid=STORAGE[2][0])
    request("other-account", "for account acct-test-2", account="acct-test-2", kid=STORAGE[2][0])
    request("late", "time 311 s before the custodian's clock", time=req_now - 311, kid=STORAGE[2][0])
    request("other-host", "for host-b, of which the custodian holds no copy", device_id="host-b", kid=STORAGE[2][0])
    at_w = CREATED[2] + W_MS
    request("at-window", "epoch 2's kid, exactly W after the copy was made", time=at_w // 1000, kid=STORAGE[2][0])
    request("past-window", "epoch 2's kid, W and 1 s after the copy was made", time=(at_w + 1000) // 1000, kid=STORAGE[2][0])
    request("ten-days", "epoch 2's kid, 10 days after the copy was made", time=(CREATED[2] + 10 * DAY_MS) // 1000, kid=STORAGE[2][0])
    request("eight-days", "epoch 2's kid, W and a day after the copy was made", time=(CREATED[2] + W_MS + DAY_MS) // 1000, kid=STORAGE[2][0])

    now_ms = req_now * 1000 + 10_000
    request_cases = [
        ("prompt", "dev-mac", 7, "e2-dev-mac", "for-epoch-2", now_ms, "prompt", "prompt", "every check passes: the owner is asked"),
        ("old-disk-copy", "dev-mac", 7, "e2-dev-mac", "for-epoch-1", now_ms, "prompt", "storage_kid_not_current", "the refusal names the held kid and epoch, for the host's one retry"),
        ("other-unlock-key", "dev-mac", 7, "e2-dev-mac", "other-signer", now_ms, "prompt", "bad_request", ""),
        ("other-account", "dev-mac", 7, "e2-dev-mac", "other-account", now_ms, "prompt", "bad_request", ""),
        ("late", "dev-mac", 7, "e2-dev-mac", "late", now_ms, "prompt", "time", ""),
        ("no-copy", "dev-mac", 7, "e2-dev-mac", "other-host", now_ms, "prompt", "no_custody", ""),
        ("demoted", "dev-phone", 8, "e2-dev-phone", "for-epoch-2", now_ms, "prompt", "not_a_custodian", ""),
        ("at-the-window", "dev-mac", 7, "e2-dev-mac", "at-window", at_w, "prompt", "prompt", "C1: created_at exactly W before the custodian's clock still releases"),
        ("past-the-window", "dev-mac", 7, "e2-dev-mac", "past-window", at_w + 1000, "prompt", "copy_too_old", "C1: more than W before"),
        ("stale-key-confirmation", "dev-mac", 7, "e2-dev-mac", "ten-days", CREATED[2] + 10 * DAY_MS, "stale", "stale_key_prompt",
         "C1: beyond W only through the stale-key confirmation, which states the age in days and the date"),
        ("auto-within-window", "dev-mac", 7, "e2-dev-mac", "for-epoch-2", now_ms, "auto", "auto_release", ""),
        ("auto-past-the-window", "dev-mac", 7, "e2-dev-mac", "past-window", at_w + 1000, "auto", "copy_too_old", "C1: auto-unlock never releases beyond W"),
        ("clock-set-back", "dev-mac", 7, "e2-dev-mac", "eight-days", CREATED[2] + DAY_MS, "prompt", "copy_too_old",
         "N3 (b): the custodian's wall clock was set back to a day after the copy, but its high-water mark is W and a day after it: its clock is the larger",
         CREATED[2] + W_MS + DAY_MS),
    ]
    request_checks = []
    for name, custodian, head, held_name, req_name, now, mode, expected, note, *rest in request_cases:
        high_water = rest[0] if rest else 0
        r = bytes.fromhex(requests[req_name]["statement"])
        s = bytes.fromhex(requests[req_name]["signature"])
        held = ref(held_name)
        try:
            got = check_request(states[head], custodian, held, r, s, now, mode, high_water)
        except Refused as e_:
            got = {"outcome": e_.code}
            if e_.code == "storage_kid_not_current":
                got["held"] = {"storage_kid": held["body"]["storage_kid"], "epoch": held["body"]["epoch"]}
        assert got["outcome"] == expected, f"request {name}: {got} != {expected}"
        case = {"name": name, "custodian": custodian, "head": head, "held": held_name, "request": req_name,
                "custodian_wall": now, "custodian_high_water": high_water, "mode": mode, "window_ms": W_MS, "expect": got}
        if note:
            case["note"] = note
        request_checks.append(case)

    # ---- C1's release log
    release_logs = []
    for name, released_at, expected, note in [
        ("released-a-withheld-key", CREATED[2] + 3_600_000, True,
         "dev-mac released epoch 1's kid an hour after epoch 2 was made: the Station had kept epoch 2 from it"),
        ("released-before-the-next", CREATED[2] - 3_600_000, False, "the release came before epoch 2 was made"),
        ("late-second-custodian", CREATED[2] + 180_000, False,
         "the owner approved on two custodians; the second released 3 minutes after the host had already rotated to epoch 2: within the 10-minute margin"),
        ("at-the-margin", CREATED[2] + RELEASE_MARGIN_MS, False, "epoch 2 made exactly 10 minutes before the release: no alarm"),
        ("past-the-margin", CREATED[2] + RELEASE_MARGIN_MS + 1, True, "1 ms more than 10 minutes"),
    ]:
        log = [{"host_trust_gen": 1, "epoch": 1, "storage_kid": STORAGE[1][0], "created_at": CREATED[1], "released_at": released_at}]
        got = release_alarm(HOST, log, ref("e2-dev-mac")["body"])
        assert got["alarm"] is expected, name
        release_logs.append({"name": name, "note": note, "log": log, "read": "e2-dev-mac", "expect": got})

    # ---- which answers end an unlock (round 4)
    unlock_runs = []
    for name, answers, note in [
        ("no-custody-first", [("dev-phone", "no_custody"), ("dev-mac", "granted")],
         "a just-promoted custodian with no copy answers first: recorded; dev-mac's grant ends the unlock"),
        ("owner-denies", [("dev-mac", "storage_kid_not_current"), ("dev-phone", "owner_denied")],
         "an automatic refusal is recorded; the owner's denial on dev-phone ends the unlock"),
        ("automatic-only", [("dev-mac", "time"), ("dev-phone", "not_a_custodian"), ("dev-newmac", "bad_request")],
         "only automatic refusals: the unlock stays open until a grant, a denial or expiry"),
        ("expires", [("dev-mac", "copy_too_old"), ("host", "expired")], "expiry ends it"),
    ]:
        unlock_runs.append({"name": name, "note": note, "answers": [{"custodian": c, "code": k} for c, k in answers],
                            "expect": run_unlock(answers)})

    # ---- grants back, checked by the host at its committed head
    grants = {}

    def grant(name, note, **kw):
        wire, details = make_grant(name, request=kw.pop("request", r2), key=kw.pop("key", STORAGE[2][1]), **kw)
        grants[name] = {"name": name, "note": note, "wire": wire, "details": details}

    grant("by-dev-mac", "dev-mac releases epoch 2's key", signer="dev-mac")
    grant("by-dev-phone", "dev-phone releases it", signer="dev-phone")
    grant("by-dev-ipad", "signed by dev-ipad (removed at 6)", signer="dev-ipad")
    grant("by-dev-desk", "names dev-desk (an Ed25519 manager), signed by a P-256 key", signer="dev-desk", signer_secret=KEYS["dev-evil"]["auth_secret"])
    grant("by-svc", "names svc-discord (a service)", signer="svc-discord", signer_secret=KEYS["dev-evil"]["auth_secret"])
    grant("by-unknown", "names dev-newphone, absent from the host's list", signer="dev-newphone", signer_secret=KEYS["dev-evil"]["auth_secret"])
    grant("forged", "names dev-mac, signed by dev-evil", signer="dev-mac", signer_secret=KEYS["dev-evil"]["auth_secret"])
    grant("high-s", "dev-mac's signature with a high S", signer="dev-mac", high=True)
    grant("other-kid", "releases epoch 1's kid for a request naming epoch 2's", signer="dev-mac", kid=STORAGE[1][0])
    grant("other-request", "answers the request for epoch 1", signer="dev-mac", request_hash=sha256(r1))
    grant("other-sealed-hash", "a sealed_hash other than the seal's", signer="dev-mac", sh_override=b"\xcc" * 32)
    grant("other-account", "for account acct-test-2", signer="dev-mac", account="acct-test-2")
    grant("other-device", "for host-b", signer="dev-mac", device_id="host-b")
    grant("v1", "today's atem-unlock-grant-v1 (sign_gen 1)", signer="dev-mac", label="atem-unlock-grant-v1")
    grant("extra-field", "an eighth field", signer="dev-mac", extra=[b"x"])

    grant_cases = [
        ("accepted-dev-mac", 7, "by-dev-mac", "accepted"),
        ("accepted-dev-phone", 7, "by-dev-phone", "accepted"),
        ("demoted-signer", 8, "by-dev-phone", "signer_not_custodian"),
        ("removed-signer", 7, "by-dev-ipad", "signer_not_custodian"),
        ("ed25519-signer", 7, "by-dev-desk", "signer_not_p256"),
        ("service-signer", 7, "by-svc", "signer_not_custodian"),
        ("unknown-signer", 7, "by-unknown", "signer_unknown"),
        ("forged", 7, "forged", "bad_signature"),
        ("high-s", 7, "high-s", "bad_signature"),
        ("kid-mismatch", 7, "other-kid", "mismatch"),
        ("request-mismatch", 7, "other-request", "mismatch"),
        ("sealed-hash-mismatch", 7, "other-sealed-hash", "mismatch"),
        ("account-mismatch", 7, "other-account", "mismatch"),
        ("device-mismatch", 7, "other-device", "mismatch"),
        ("v1-grant", 7, "v1", "malformed"),
        ("extra-field", 7, "extra-field", "malformed"),
        ("home-branch", None, "by-dev-mac", "accepted"),
        ("home-branch-forged", None, "forged", "bad_signature"),
    ]
    grant_checks = []
    for name, head, grant_name, expected in grant_cases:
        try:
            key = accept_grant(None if head is None else states[head], r2, grants[grant_name]["wire"],
                               home_sign_pub=KEYS["dev-mac"]["auth_pub"])
            got = {"outcome": "accepted", "storage_key": key.hex()}
        except Refused as e_:
            got = {"outcome": e_.code}
        assert got["outcome"] == expected, f"grant {name}: {got} != {expected}"
        case = {"name": name, "host_head": head, "request": "for-epoch-2", "grant": grant_name, "expect": got}
        if head is None:
            case["note"] = "I4: a host with no device list pinned checks the home Astation's grant with its pinned astation_sign_pub (dev-mac's auth_key)"
            case["home_astation_sign_pub"] = KEYS["dev-mac"]["auth_pub"].hex()
        grant_checks.append(case)

    hints = unlock_hints("unlock-1", unlock_id="3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b", created_at=req_now * 1000,
                         request_hash=sha256(r2), recipients=states[7].custodians(),
                         resolved_reason="granted", resolved_at=req_now * 1000 + 20_000)

    custodians = {str(s): states[s].custodians() for s in range(6, 14)}
    hosts = {str(s): {h: (None if states[s].host_tenure(h) is None else [r["gen"] for r in states[s].host_tenure(h)])
                      for h in (HOST, "host-b")} for s in range(6, 14)}

    return {
        "schema": "atem-custody-vectors-v1",
        "about": (
            "Unlock custody (designs/e2e-encryption.md \"Unlock custody (#234)\"): the custody object a host writes "
            "for each custodian, the Station's order of copies, a custodian's reads and request checks (with C1's "
            "window W, 7 days, owner decision 2026-12-14), the host's reading of the Station's answers, "
            "the bridge, the unlock_requested push hints, and the atem-unlock-grant-v2 a custodian signs back. "
            "Generated by scripts/gen-custody-vectors.py, which first reproduces other code's known answers (the r9 "
            "test keys, log L, a push hint, step 2a's unlock request and grant); every outcome is derived by the "
            "replay, reader and rules written there. Wire objects are as on the wire (base64url without padding in "
            "r9 objects, standard base64 in SignedWire); everything else is lowercase hex. Ed25519 signatures are "
            "deterministic; P-256 signatures are RFC 6979 with low S, which the p256 crate reproduces byte for byte "
            "(CryptoKit's are randomized: Swift checks that they verify). Seals' ephemeral keys are "
            "DeriveKeyPair(ikm_e), ikm_e = SHA-256(enc([\"atem-custody-test-ikm\", name]))."
        ),
        "inputs": {
            "account_id": ACCOUNT,
            "genesis_hash": genesis,
            "window_ms": W_MS,
            "keys_note": "r9 test keys (r9-vectors-keys.json): secret = SHA-256(enc([\"atem-r9-test-key\", label])); the unlock-auth key and E are step 0-1's and step 2a's",
            "keys": {
                **{n: {"auth_alg": KEYS[n]["auth_alg"], "auth_secret": KEYS[n]["auth_secret"].hex(), "auth_pub": KEYS[n]["auth_pub"].hex(),
                       "enc_secret": KEYS[n]["enc_secret"].hex(), "enc_pub": KEYS[n]["enc_pub"].hex(), "enc_kid": enc_kid(KEYS[n]["enc_pub"])}
                   for n in ("dev-mac", "dev-phone", "dev-ipad", "dev-desk", "dev-evil", "dev-newmac")},
                **{n: {"host_secret": KEYS[n]["host_secret"].hex(), "host_pub": KEYS[n]["host_pub"].hex()} for n in ("host-a", "host-a-gen-2", "host-evil", "host-b")},
                "unlock_auth": {"seed": UNLOCK_AUTH_SEED.hex(), "pub": ed_public(UNLOCK_AUTH_SEED).hex()},
                "unlock_auth_after_reset": {"seed": RESET_UNLOCK_AUTH_SEED.hex(), "pub": ed_public(RESET_UNLOCK_AUTH_SEED).hex()},
                "unlock_auth_after_again": {"seed": AGAIN_UNLOCK_AUTH_SEED.hex(), "pub": ed_public(AGAIN_UNLOCK_AUTH_SEED).hex()},
                "host_b_unlock_auth": {"seed": HOST_B_UNLOCK_SEED.hex(), "pub": ed_public(HOST_B_UNLOCK_SEED).hex()},
                "E": {"secret": E_SECRET.hex(), "pub": x_public(E_SECRET).hex()},
            },
            "storage_keys": {
                **{f"host-a gen 1 epoch {n}": {"kid": kid, "key": key.hex(), "created_at": CREATED[n]} for n, (kid, key) in STORAGE.items()},
                "host-a gen 2 epoch 1": {"kid": GEN2[0], "key": GEN2[1].hex()},
                "legacy_kid": LEGACY_KID,
                "reset": {"kid": RESET[0], "key": RESET[1].hex()},
                "conflict": {"kid": CONFLICT[0], "key": CONFLICT[1].hex()},
                "restored": {"kid": RESTORED[0], "key": RESTORED[1].hex()},
                "forged": {"kid": FORGED[0], "key": FORGED[1].hex()},
                "honest epoch 4": {"kid": HONEST4[0], "key": HONEST4[1].hex()},
                "garbage under epoch 3's kid": {"kid": STORAGE[3][0], "key": GARBAGE.hex()},
                "own at 2^53-1": {"kid": OWN_MAX[0], "key": OWN_MAX[1].hex()},
                "host-b epoch 1": {"kid": HOST_B[0], "key": HOST_B[1].hex()},
            },
        },
        "chain": entries,
        "heads": heads,
        "custodians": custodians,
        "host_generations": hosts,
        "objects": list(objects.values()),
        "reads": reads,
        "bridges": bridges,
        "station": station_seqs,
        "station_keeps": keeps,
        "host_answers": host_answers,
        "requests": list(requests.values()),
        "request_checks": request_checks,
        "release_logs": release_logs,
        "unlock_runs": unlock_runs,
        "unlock_hints": hints,
        "grants": list(grants.values()),
        "grant_checks": grant_checks,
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
