#!/usr/bin/env python3
"""Generates, or checks, the account Credentials vectors (build step 5).

The formats are designs/e2e-encryption.md "Credentials formats (build step
5)" and designs/credentials.md (the four scopes and the references). This
script writes them down a second time, from that text, with Python's
standard library and the `cryptography` package only (as
scripts/check-r9-vectors.py), and no code of this repository:

- `enc`: a 4-byte big-endian length before every field, label first;
- HKDF-SHA256 and HMAC-SHA256;
- XChaCha20-Poly1305: HChaCha20 written here
  (draft-irtf-cfrg-xchacha-03 §2.2) over the package's ChaCha20-Poly1305;
- P-256 ECDSA with SHA-256: the nonce of RFC 6979 §3.2 written here, the
  signature as 64-byte r||s with low S (what atem requires);
- RFC 9180 HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
  ChaCha20-Poly1305, written here from the RFC; the ephemeral key of a seal
  is DeriveKeyPair(ikm_e) (RFC 9180 §7.1.3), which is what the `hpke` crate
  does with the first 32 bytes its RNG gives, so a Rust test reproduces a
  seal with an RNG that yields `ikm_e`.

Before it writes anything it reproduces known answers the Rust code
computed: the `e1.` field vector (src/memory/account_keys.rs `E1_VECTOR`),
the device certificate's RFC 6979 signature and the K grant (opened to K)
of src/memory/kat_tests.rs. So its primitives are the ones the shared core
(`atem_client::credentials`) uses, and a mismatch there is a format
question, not a primitive one.

Every expectation is derived, not hand-typed: a strict reader written
here (the statements' parsers, the host's signer classes against a modelled
committed device list, the signature, then the account, device and `c1.`
checks) gives each refusal's class and effect, and refuses unless it is the
class the case was built for; a read model gives each whole read's outcome
(the floor, the directory's pins, the manifest, the row); a floor model
gives each step of a floor's sequence; and the rules of "The `credentials`
launch mode" and "Reading" give the resolution cases (`resolve_anthropic`,
`resolve_openai`, `cred_get`). `remote_label` and `project_key_of_remote` are written again
from `atem_client::project`.

Usage:
  python3 -I scripts/gen-cred-vectors.py OUT.json          # write
  python3 -I scripts/gen-cred-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/credentials/credentials-v1.json.
The statements carry a `signer` field naming the device-list member whose
P-256 `auth_key` signed: any current manager may sign (owner decision
2026-12-13, #236 question 2).
"""

import base64
import hashlib
import hmac
import json
import re
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

# ------------------------------------------------------------ primitives


def enc(fields):
    out = bytearray()
    for field in fields:
        if isinstance(field, str):
            field = field.encode("utf-8")
        out += len(field).to_bytes(4, "big") + field
    return bytes(out)


def u64(n):
    return n.to_bytes(8, "big")


def sha256(data):
    return hashlib.sha256(data).digest()


def hmac256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf32(ikm, info):
    """HKDF-SHA256 with an empty salt (RFC 5869: HashLen zero bytes), L = 32."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


def b64(data):
    return base64.b64encode(data).decode("ascii")


MASK32 = 0xFFFFFFFF


def _rotl(v, c):
    return ((v << c) & MASK32) | (v >> (32 - c))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotl(s[b] ^ s[c], 7)


def hchacha20(key, nonce16):
    """draft-irtf-cfrg-xchacha-03 §2.2: 20 rounds, no final addition, words
    0-3 and 12-15 out, little-endian."""
    assert len(key) == 32 and len(nonce16) == 16
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += [int.from_bytes(key[i : i + 4], "little") for i in range(0, 32, 4)]
    s += [int.from_bytes(nonce16[i : i + 4], "little") for i in range(0, 16, 4)]
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12)
        _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14)
        _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15)
        _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13)
        _quarter(s, 3, 4, 9, 14)
    return b"".join(w.to_bytes(4, "little") for w in s[0:4] + s[12:16])


def xchacha_seal(key, nonce24, plain, aad):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\x00" * 4 + nonce24[16:], plain, aad)


def xchacha_open(key, nonce24, sealed, aad):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).decrypt(b"\x00" * 4 + nonce24[16:], sealed, aad)


# P-256 ECDSA, RFC 6979 nonce (SHA-256; qlen = hlen = 256, so bits2int is a
# plain big-endian integer), low S. k*G comes from the package: the public
# key of the scalar k.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def p256_public(secret):
    key = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _x_of_k_g(k):
    return ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers().x


def p256_sign(secret, message):
    x = int.from_bytes(secret, "big")
    h1 = sha256(message)
    z = int.from_bytes(h1, "big")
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
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if len(signature) != 64 or not (0 < s <= P256_N // 2):
        return False
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)
    try:
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def x25519_public(secret):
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
    return secret, x25519_public(secret)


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


def hpke_seal(recipient_public, info, plaintext, ikm_e):
    secret_e, enc_key = hpke_derive_key_pair(ikm_e)
    dh = x25519.X25519PrivateKey.from_private_bytes(secret_e).exchange(
        x25519.X25519PublicKey.from_public_bytes(recipient_public)
    )
    key, nonce = _hpke_schedule(dh, enc_key, recipient_public, info)
    return enc_key, ChaCha20Poly1305(key).encrypt(nonce, plaintext, b"")


def hpke_open(secret, enc_key, ct, info):
    recipient_public = x25519_public(secret)
    dh = x25519.X25519PrivateKey.from_private_bytes(secret).exchange(
        x25519.X25519PublicKey.from_public_bytes(enc_key)
    )
    key, nonce = _hpke_schedule(dh, enc_key, recipient_public, info)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, b"")


# --------------------------------------------- known answers (Rust's own)


def self_check():
    """Fails unless the primitives above give the Rust code's known answers."""
    # src/memory/account_keys.rs E1_VECTOR: "use port 27183", record mem-1,
    # field content, K = [7; 32], nonce 00 01 .. 17, kid 0123abcd.
    nonce = bytes(range(24))
    sealed = xchacha_seal(b"\x07" * 32, nonce, b"use port 27183", b"mem-1\ncontent")
    e1 = "e1.0123abcd." + b64(nonce + sealed)
    assert e1 == (
        "e1.0123abcd.AAECAwQFBgcICQoLDA0ODxAREhMUFRYX3WTOpYpzKdEF9bZ23tEau96ycT/fld12nKOh2bIB"
    ), "XChaCha20-Poly1305 doesn't match the e1. vector"
    # src/memory/kat_tests.rs: the certificate's RFC 6979 signature by the
    # Astation scalar 32 x 55.
    certificate = bytes.fromhex(
        "000000176174656d2d6465766963652d76657269666965642d763100000006616363742d3100000008"
        "0000000000000001000000056465762d31000000207b4e909bbe7ffe44c465a220037d608ee35897d3"
        "1ef972f07f74892cb0f73f1300000020a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f86412"
        "7ff9383455a4f00000002017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e180"
        "80ce000000208e38877976a0c0ca63cfbb24ffa209178b2eb2f290de41544279d38305fe8007000000"
        "080000000000000001"
    )
    assert p256_sign(b"\x55" * 32, certificate).hex() == (
        "d6cc6dec219c3365efa911d66e3ce76dcc716e6f505559e326902864b521e20b"
        "33ef21d4b1bedd5ebd014fe8c4a079b500e5d444be043890cdb5c024c49b5ab9"
    ), "RFC 6979 doesn't match the certificate signature"
    # The fixed K grant opens to K = 32 x 99 with the device key 32 x 11.
    info = bytes.fromhex(
        "000000126174656d2d6772616e742d696e666f2d763100000006616363742d31000000014b0000000564"
        "65762d31000000207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f1300"
        "000008303132336162636400000000"
    )
    k = hpke_open(
        b"\x11" * 32,
        bytes.fromhex("b5aad53eeb4319e1d910ec0440f849d19e0a3aa9fe3bcb91342bd80e48835755"),
        bytes.fromhex(
            "c3f37d28128d3516989f0a41d3c087f40ef8b17cbaa114ab928e4f5ae764136eba6d809254b08bd34769"
            "4a94c6510500"
        ),
        info,
    )
    assert k == b"\x99" * 32, "HPKE doesn't open the fixed K grant"


# ------------------------------------------------------- the formats


NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
KID_RE = re.compile(r"[0-9a-f]{8}")
MAX_ENTRIES = 1024
COUNTER_MAX = 2**62  # directory, manifest and dir_counter counters: above it, malformed


def name_ok(name):
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


def ascii_lower(name):
    return name.translate({c: c + 32 for c in range(ord("A"), ord("Z") + 1)})


def remote_label(url):
    """`atem_client::project::remote_label`, written again from its doc."""
    u = url.strip()
    if not u:
        return None
    if "://" in u:
        rest = u[u.index("://") + 3 :]
        authority, _, path = rest.partition("/")
        host = authority.rsplit("@", 1)[-1]
        if ":" in host:
            h, port = host.rsplit(":", 1)
            if re.fullmatch(r"[0-9]+", port):
                host = h
    elif ":" in u:
        left, path = u.split(":", 1)
        host = left.rsplit("@", 1)[-1]
    else:
        return None
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not host or not path:
        return None
    return f"{host}/{path}"


def project_key_of_remote(url):
    label = remote_label(url)
    return label.lower() if label is not None else None


def i_name(index_key):
    return hkdf32(index_key, b"atem-idx-name-v1")


def i_scope(index_key):
    return hkdf32(index_key, b"atem-idx-scope-v1")


UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def scope_ok(kind, ident=None):
    """credentials.md "Scopes and keys": a scope's kind and its id."""
    if kind == "global":
        return ident is None
    if not isinstance(ident, str):
        return False
    if kind == "host":
        return ID_RE.fullmatch(ident) is not None
    if kind == "project":
        return UUID4_RE.fullmatch(ident) is not None
    if kind == "repo":
        return ident != "" and not ident.startswith("local:") and ident.lower() == ident
    return False


def scope_input(kind, ident=None):
    """`enc("global")`, `enc("host", host_id)`, `enc("project", project_id)`
    or `enc("repo", repo_key)`."""
    assert scope_ok(kind, ident), (kind, ident)
    return enc([kind]) if ident is None else enc([kind, ident])


def scope_hmac(index_key, kind, ident=None):
    return hmac256(i_scope(index_key), scope_input(kind, ident))


SERVICE_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,30}[A-Za-z0-9])?")
NAMES_LIST = "atem.names"
# White_Space (the core reads it from its pinned Unicode data): a
# connection's name is in its canonical form, so none at either end.
WHITE_SPACE = "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"


def connection_name_ok(name):
    """The display-name rule (atem-identity.md), as far as these vectors go:
    the canonical form (NFC, no White_Space at either end), 1 to 64
    characters, no Cc, Cf, Zl, Zp or Co. The rule's own edges (the joiners
    a name may hold, a name of blank-like characters only) are
    session/identity-v1.json's; no case here turns on them or on a Unicode
    version."""
    import unicodedata

    return (
        isinstance(name, str)
        and 1 <= len(name) <= 64
        and unicodedata.normalize("NFC", name) == name
        and name[0] not in WHITE_SPACE
        and name[-1] not in WHITE_SPACE
        and not any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "Co") for c in name)
    )


def reference(text):
    """credentials.md "The two kinds": what a row is named. A `:` makes it a
    connection (the first one ends the service), `atem.names` in any ASCII
    case is the list, anything else a named value. Returns its kind, or
    raises `Refused("malformed", reason)`."""
    if ":" in text:
        service, name = text.split(":", 1)
        if SERVICE_RE.fullmatch(service) is None:
            raise Refused("malformed", "a connection's service is outside the service rule")
        if not connection_name_ok(name):
            raise Refused("malformed", "a connection's name is outside the display-name rule")
        return "connection"
    if ascii_lower(text) == NAMES_LIST:
        return "names"
    if not name_ok(text):
        raise Refused("malformed", "a name is outside the name rule")
    return "value"


def name_hmac(index_key, scope, ref):
    reference(ref)
    return hmac256(i_name(index_key), enc([scope, ascii_lower(ref)]))


def value_aad(account, scope, kid, nhmac, version):
    return enc(["atem-cred-v1", account, scope, kid, nhmac, u64(version)])


def name_aad(account, scope, kid, nhmac, version):
    return enc(["atem-cred-name-v1", account, scope, kid, nhmac, u64(version)])


def c1(kid, key, nonce, plain, aad):
    return "c1." + kid + "." + b64(nonce + xchacha_seal(key, nonce, plain, aad))


def ct_hash(c1_text):
    """SHA-256 of the exact `c1.` text, as ASCII bytes."""
    return sha256(c1_text.encode("ascii"))


def row_statement(account, signer, scope, kid, nhmac, version, value_hash, display_hash):
    return enc(
        ["atem-cred-row-v1", account, signer, scope, kid, nhmac, u64(version), value_hash, display_hash]
    )


def manifest_entry(nhmac, version, value_hash):
    return enc([nhmac, u64(version), value_hash])


def manifest_statement(account, signer, scope, kid, counter, entries):
    """`entries`: (name_hmac, version, ct_hash); sorted by name_hmac here."""
    fields = ["atem-cred-manifest-v1", account, signer, scope, kid, u64(counter)]
    fields += [manifest_entry(*e) for e in sorted(entries, key=lambda e: e[0])]
    return enc(fields)


def directory_entry(scope, manifest_counter, manifest_hash, kid):
    return enc([scope, u64(manifest_counter), manifest_hash, kid])


def directory_statement(account, signer, counter, index_kid, entries):
    """`entries`: (scope_hmac, manifest counter, manifest hash, kid); sorted
    by scope_hmac here."""
    fields = ["atem-scope-directory-v1", account, signer, u64(counter), index_kid]
    fields += [directory_entry(*e) for e in sorted(entries, key=lambda e: e[0])]
    return enc(fields)


def grant_info(account, kind, device_id, device_pub, kid, scope):
    return enc(["atem-cred-grant-info-v1", account, kind, device_id, device_pub, kid, scope])


def grant_statement(account, signer, kind, device_id, device_pub, kid, scope, dir_counter, sealed):
    return enc(
        [
            "atem-cred-grant-v1",
            account,
            signer,
            kind,
            device_id,
            device_pub,
            kid,
            scope,
            u64(dir_counter),
            sealed,
        ]
    )


def sealed_hash(encapped, ciphertext):
    return sha256(enc([encapped, ciphertext]))


# ------------------------------------------ the reader (the refusals)


class Refused(Exception):
    """A reader's refusal: its class, the exit code (or "ignored" for a
    grant), and why."""

    def __init__(self, cls, reason):
        super().__init__(reason)
        self.cls = cls
        self.reason = reason


EXIT_OF = {
    "malformed": 6,
    "bad_signature": 6,
    "signer_not_manager": 6,
    "signer_not_p256": 6,
    "mismatch": 6,
    "signer_unknown": 1,
}


def dec(data):
    fields, i = [], 0
    while i < len(data):
        if len(data) - i < 4:
            raise Refused("malformed", "truncated")
        n = int.from_bytes(data[i : i + 4], "big")
        i += 4
        if len(data) - i < n:
            raise Refused("malformed", "truncated")
        fields.append(data[i : i + n])
        i += n
    return fields


def _text(field, what):
    try:
        out = field.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("malformed", f"{what} is not UTF-8") from None
    if not out:
        raise Refused("malformed", f"{what} is empty")
    return out


def _id(field, what):
    out = _text(field, what)
    if not ID_RE.fullmatch(out):
        raise Refused("malformed", f"{what} is outside the id rule")
    return out


def _kid(field, what):
    out = _text(field, what)
    if not KID_RE.fullmatch(out):
        raise Refused("malformed", f"{what} isn't 8 lowercase hex characters")
    return out


def _u64(field, what, low=1, high=2**64 - 1):
    if len(field) != 8:
        raise Refused("malformed", f"{what} isn't 8 bytes")
    out = int.from_bytes(field, "big")
    if out < low:
        raise Refused("malformed", f"{what} is {out}")
    if out > high:
        raise Refused("malformed", f"{what} is above 2^62")
    return out


def _b32(field, what):
    if len(field) != 32:
        raise Refused("malformed", f"{what} isn't 32 bytes")
    return field


def _label(fields, label):
    if not fields or fields[0] != label.encode():
        raise Refused("malformed", "unexpected label")


def _ascending(keys, what):
    for a, b in zip(keys, keys[1:]):
        if not a < b:
            raise Refused("malformed", f"{what} not in strictly ascending order")


def parse_row(data):
    f = dec(data)
    _label(f, "atem-cred-row-v1")
    if len(f) != 9:
        raise Refused("malformed", f"a row has 9 fields, not {len(f)}")
    return {
        "account": _text(f[1], "account"),
        "signer": _id(f[2], "signer"),
        "scope_hmac": _b32(f[3], "scope_hmac"),
        "kid": _kid(f[4], "kid"),
        "name_hmac": _b32(f[5], "name_hmac"),
        "version": _u64(f[6], "version"),
        "ct_hash": _b32(f[7], "ct_hash"),
        "name_ct_hash": _b32(f[8], "name_ct_hash"),
    }


def parse_manifest(data):
    f = dec(data)
    _label(f, "atem-cred-manifest-v1")
    if len(f) < 6:
        raise Refused("malformed", "a manifest has at least 6 fields")
    if len(f) - 6 > MAX_ENTRIES:
        raise Refused("malformed", "more than 1,024 entries")
    out = {
        "account": _text(f[1], "account"),
        "signer": _id(f[2], "signer"),
        "scope_hmac": _b32(f[3], "scope_hmac"),
        "kid": _kid(f[4], "kid"),
        "counter": _u64(f[5], "counter", high=COUNTER_MAX),
        "entries": {},
    }
    keys = []
    for raw in f[6:]:
        e = dec(raw)
        if len(e) != 3:
            raise Refused("malformed", f"a manifest entry has 3 parts, not {len(e)}")
        nh = _b32(e[0], "name_hmac")
        out["entries"][nh] = (_u64(e[1], "version"), _b32(e[2], "ct_hash"))
        keys.append(nh)
    _ascending(keys, "entries")
    return out


def parse_directory(data):
    f = dec(data)
    _label(f, "atem-scope-directory-v1")
    if len(f) < 5:
        raise Refused("malformed", "a directory has at least 5 fields")
    if len(f) - 5 > MAX_ENTRIES:
        raise Refused("malformed", "more than 1,024 entries")
    out = {
        "account": _text(f[1], "account"),
        "signer": _id(f[2], "signer"),
        "counter": _u64(f[3], "counter", high=COUNTER_MAX),
        "index_kid": _kid(f[4], "index_kid"),
        "entries": {},
    }
    keys = []
    for raw in f[5:]:
        e = dec(raw)
        if len(e) != 4:
            raise Refused("malformed", f"a directory entry has 4 parts, not {len(e)}")
        sh = _b32(e[0], "scope_hmac")
        out["entries"][sh] = (
            _u64(e[1], "manifest counter", high=COUNTER_MAX),
            _b32(e[2], "manifest_hash"),
            _kid(e[3], "kid"),
        )
        keys.append(sh)
    _ascending(keys, "entries")
    return out


def parse_grant(data):
    f = dec(data)
    _label(f, "atem-cred-grant-v1")
    if len(f) != 10:
        raise Refused("malformed", f"a grant has 10 fields, not {len(f)}")
    kind = _text(f[3], "type")
    if kind not in ("index", "scope"):
        raise Refused("malformed", "type is neither index nor scope")
    scope = f[7]
    if kind == "index" and scope:
        raise Refused("malformed", "an index grant names a scope")
    if kind == "scope":
        _b32(scope, "scope_hmac")
    return {
        "account": _text(f[1], "account"),
        "signer": _id(f[2], "signer"),
        "type": kind,
        "device_id": _id(f[4], "device_id"),
        "device_pub": _b32(f[5], "device_pub"),
        "kid": _kid(f[6], "kid"),
        "scope_hmac": scope,
        "dir_counter": _u64(f[8], "dir_counter", high=COUNTER_MAX),
        "sealed_hash": _b32(f[9], "sealed_hash"),
    }


PARSERS = {
    "row": parse_row,
    "manifest": parse_manifest,
    "directory": parse_directory,
    "grant": parse_grant,
}


def check_signer(members, signer):
    """The host's signer classes, at its committed device-list head."""
    m = members.get(signer)
    if m is None:
        raise Refused("signer_unknown", "the signer isn't in this host's committed device list")
    if m["state"] == "removed" or m["kind"] == "service" or "manage" not in m["roles"]:
        raise Refused("signer_not_manager", "the signer isn't a current member holding manage")
    if m["alg"] != "p256":
        raise Refused("signer_not_p256", "the signer's auth_key isn't P-256")
    return m


def verify_statement(members, kind, statement, signature, context):
    """Parse, then the signer's class, then the signature, then the context:
    the order a host reads one statement in."""
    parsed = PARSERS[kind](statement)
    m = check_signer(members, parsed["signer"])
    if len(signature) != 64:
        raise Refused("bad_signature", "a signature is 64 bytes")
    if not p256_verify(m["pub"], signature, statement):
        raise Refused("bad_signature", "the signature doesn't verify with the signer's auth_key (low S)")
    if parsed["account"] != context["account"]:
        raise Refused("mismatch", "another account")
    if kind == "grant" and (
        parsed["device_id"] != context["device_id"] or parsed["device_pub"] != context["device_pub"]
    ):
        raise Refused("mismatch", "a grant for another device")
    if kind == "row" and "value_c1" in context:
        text = context["value_c1"]
        if text.split(".")[1] != parsed["kid"]:
            raise Refused("mismatch", "the value's c1. kid isn't the row's kid")
        if ct_hash(text) != parsed["ct_hash"]:
            raise Refused("mismatch", "ct_hash isn't the SHA-256 of the value's c1. text")
    return parsed


def expected_effect(members, kind, statement, signature, context):
    try:
        verify_statement(members, kind, statement, signature, context)
    except Refused as r:
        effect = {"class": r.cls, "reason": r.reason}
        if kind == "grant":
            effect["grant"] = "ignored"
        else:
            effect["exit"] = EXIT_OF[r.cls]
        return effect
    return {"accepted": True}


# --------------------------------------------- floors and reads


def floor_grant(floor, dir_counter):
    """A grant's dir_counter raises the counter and clears the hash."""
    counter, _ = floor
    return (dir_counter, None) if dir_counter > counter else floor


def floor_directory(floor, counter, digest):
    """(new floor, None) or (floor, why refused)."""
    f_counter, f_hash = floor
    if counter < f_counter:
        return floor, f"directory counter {counter} is below this host's floor {f_counter}"
    if counter == f_counter and f_hash is not None and f_hash != digest:
        return floor, f"another directory at this host's floor {f_counter}"
    return (counter, digest), None


def read_model(members, context, case):
    """One `atem cred get` of one name in one scope, in "Reading"'s order:
    the grants (a bad one ignored), the floor, the directory, step 3 (the
    index grant), step 4 (a grant at the kid the directory pins), the
    manifest against its pin (one more `GET device` for a manifest above
    the pin), the row."""
    floor = (case["floor"]["counter"], case["floor"]["hash"])

    def outcome(result):
        result["floor_after"] = {"counter": floor[0], "hash": floor[1].hex() if floor[1] else None}
        return result

    grants = []
    for g in case["grants"]:
        try:
            grants.append(verify_statement(members, "grant", g["statement"], g["signature"], context))
        except Refused:
            continue
    for g in grants:
        floor = floor_grant(floor, g["dir_counter"])
    directories = [case["directory"]] + ([case["refetch"]] if "refetch" in case else [])
    try:
        for attempt, part in enumerate(directories):
            d_bytes = part["statement"]
            d = verify_statement(members, "directory", d_bytes, part["signature"], context)
            floor, why = floor_directory(floor, d["counter"], sha256(d_bytes))
            if why:
                raise Refused("mismatch", why)
            if not any(g["type"] == "index" and g["kid"] == d["index_kid"] for g in grants):
                return outcome({"exit": 3, "class": "no_grant",
                                "reason": "no index grant for the directory's index_kid"})
            pin = d["entries"].get(case["scope_hmac"])
            assert pin is not None, "the read's scope is in its directory"
            if not any(g["type"] == "scope" and g["scope_hmac"] == case["scope_hmac"] and g["kid"] == pin[2]
                       for g in grants):
                return outcome({"exit": 3, "class": "no_grant",
                                "reason": "no grant for the scope at the kid the directory pins"})
            m_bytes = case["manifest"]["statement"]
            m = verify_statement(members, "manifest", m_bytes, case["manifest"]["signature"], context)
            if m["scope_hmac"] != case["scope_hmac"]:
                raise Refused("mismatch", "the manifest's scope_hmac isn't the scope asked for (not in the directory)")
            if m["counter"] > pin[0] and attempt == 0:
                assert "refetch" in case, "a manifest above the pin is read with its re-fetch"
                continue
            if m["counter"] != pin[0]:
                raise Refused("mismatch", "the manifest counter isn't the directory's pin")
            if sha256(m_bytes) != pin[1]:
                raise Refused("mismatch", "the manifest's hash isn't the directory's pin")
            if m["kid"] != pin[2]:
                raise Refused("mismatch", "the manifest's kid isn't the directory's pin")
            break
        entry = m["entries"].get(case["name_hmac"])
        assert entry is not None, "the read's name is listed"
        r_bytes = case["row"]["statement"]
        r = verify_statement(
            members, "row", r_bytes, case["row"]["signature"], dict(context, value_c1=case["value_c1"])
        )
        if r["scope_hmac"] != m["scope_hmac"]:
            raise Refused("mismatch", "the row's scope_hmac isn't its manifest's")
        if (r["name_hmac"], r["version"], r["ct_hash"]) != (case["name_hmac"], entry[0], entry[1]):
            raise Refused("mismatch", "the row isn't its manifest entry")
        if r["kid"] != m["kid"]:
            raise Refused("mismatch", "the row's kid isn't its manifest's")
        if ct_hash(case["name_c1"]) != r["name_ct_hash"]:
            raise Refused("mismatch", "name_ct_hash isn't the SHA-256 of the display name's c1. text")
    except Refused as r:
        return outcome({"exit": EXIT_OF[r.cls], "class": r.cls, "reason": r.reason})
    return outcome({"exit": 0})


# ------------------------------------------- resolution (the rules)

API_KEY, AUTH_TOKEN, BASE_URL = "anthropic_api_key", "anthropic_auth_token", "anthropic_base_url"
DEFAULT_UPSTREAM = "https://api.anthropic.com"


def key_ok(value):
    return 1 <= len(value.encode("utf-8")) <= 4096 and all(0x21 <= ord(c) <= 0x7E for c in value)


LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


IPV4_NUMBER_RE = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")


def dns_name_ok(host):
    """A host a WHATWG URL parser classifies as a domain, within the label
    rules: labels of 1-63 letters, digits and hyphens, neither starting nor
    ending with a hyphen, joined by single dots, at most 253 bytes (so no
    empty label, no trailing dot); and WHATWG's "ends in a number" test on
    the last label: not decimal digits only (which covers a leading-zero
    octal label) and not `0x`/`0X` followed only by hex digits, none
    included. Other labels may be all digits. So no IPv4 literal in any
    WHATWG form, and no bracketed IPv6 one."""
    if not (1 <= len(host) <= 253):
        return False
    labels = host.split(".")
    if not all(LABEL_RE.fullmatch(label) for label in labels):
        return False
    return not IPV4_NUMBER_RE.fullmatch(labels[-1])


def base_url_ok(value):
    """`https://`, a DNS name, an optional `:port` (1-65535, no leading
    zero), an optional path; visible ASCII only, no `?` or `#`, at most
    2,048 bytes."""
    if not (1 <= len(value) <= 2048) or not all(0x21 <= ord(c) <= 0x7E for c in value):
        return False
    if not value.startswith("https://") or "?" in value or "#" in value:
        return False
    authority = value[len("https://") :].split("/", 1)[0]
    host, sep, port = authority.partition(":")
    if not dns_name_ok(host):
        return False
    if sep and not (re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535):
        return False
    return True


def scopes_in_order(case):
    """The repo first (unless there is none, or it is a `local:` key), then
    global."""
    out = []
    repo = case["repo"]
    if repo is not None and not repo.startswith("local:"):
        out.append(("repo", case["scopes"]["repo"]))
    out.append(("global", case["scopes"]["global"]))
    return out


def _names(scope):
    return {ascii_lower(n): v for n, v in scope["entries"].items()}


def _reachable(scope):
    """None to pass over, or a refusal of the read (exit, code), or "ok"."""
    if not scope["in_directory"]:
        return None
    if scope["grant"] != "current":
        return (3, "cred_no_grant")
    if not scope.get("manifest_served", True):
        return (1, "cred_unavailable")
    return "ok"


def resolve_anthropic(case):
    """The launch mode's rule: the first granted scope that holds a key or
    ANTHROPIC_BASE_URL is the one unit everything comes from."""
    if not case.get("index_grant", True):
        return {"refused": "cred_no_grant", "detail": "no_index_grant"}
    for name, scope in scopes_in_order(case):
        state = _reachable(scope)
        if state is None:
            continue
        if state != "ok":
            return {"refused": state[1], "scope": name}
        names = _names(scope)
        keys = [k for k in (API_KEY, AUTH_TOKEN) if k in names]
        if not keys and BASE_URL not in names:
            continue
        if not scope.get("rows_served", True):
            return {"refused": "cred_unavailable", "scope": name}
        if len(keys) == 2:
            return {"refused": "no_key", "scope": name, "detail": "both_kinds"}
        if not keys:
            return {"refused": "no_key", "scope": name, "detail": "base_url_only"}
        if not key_ok(names[keys[0]]):
            return {"refused": "no_key", "scope": name, "detail": "key_invalid"}
        if BASE_URL in names and not base_url_ok(names[BASE_URL]):
            return {"refused": "no_key", "scope": name, "detail": "base_url_invalid"}
        return {
            "scope": name,
            "key": keys[0].upper(),
            "header": "x-api-key" if keys[0] == API_KEY else "authorization: Bearer",
            "upstream": names.get(BASE_URL, DEFAULT_UPSTREAM),
        }
    return {"refused": "no_key", "detail": "none"}


OPENAI_KEY, OPENAI_URL = "openai_api_key", "openai_base_url"
# OpenAI's base URL means what OpenAI's SDKs mean: `/v1` included.
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"


def resolve_openai(case):
    """Codex's `credentials` launch: the same rule with OpenAI's names, one
    key kind (`OPENAI_API_KEY`, sent as `Authorization: Bearer`): the
    first granted scope that holds the key or OPENAI_BASE_URL is the one
    unit everything comes from; an Anthropic key there counts for nothing."""
    if not case.get("index_grant", True):
        return {"refused": "cred_no_grant", "detail": "no_index_grant"}
    for name, scope in scopes_in_order(case):
        state = _reachable(scope)
        if state is None:
            continue
        if state != "ok":
            return {"refused": state[1], "scope": name}
        names = _names(scope)
        if OPENAI_KEY not in names and OPENAI_URL not in names:
            continue
        if not scope.get("rows_served", True):
            return {"refused": "cred_unavailable", "scope": name}
        if OPENAI_KEY not in names:
            return {"refused": "no_key", "scope": name, "detail": "base_url_only"}
        if not key_ok(names[OPENAI_KEY]):
            return {"refused": "no_key", "scope": name, "detail": "key_invalid"}
        if OPENAI_URL in names and not base_url_ok(names[OPENAI_URL]):
            return {"refused": "no_key", "scope": name, "detail": "base_url_invalid"}
        return {
            "scope": name,
            "key": OPENAI_KEY.upper(),
            "header": "authorization: Bearer",
            "upstream": names.get(OPENAI_URL, DEFAULT_OPENAI_BASE_URL),
        }
    return {"refused": "no_key", "detail": "none"}


def cred_get(case):
    """`atem cred get <name>` (no --project/--global): exit code and scope,
    for a host that reads its repo's scope and global."""
    if not case.get("index_grant", True):
        return {"exit": 3}
    want = ascii_lower(case["name"])
    for name, scope in scopes_in_order(case):
        state = _reachable(scope)
        if state is None:
            continue
        if state != "ok":
            return {"exit": state[0], "scope": name}
        if want in _names(scope):
            if not scope.get("rows_served", True):
                return {"exit": 1, "scope": name}
            return {"exit": 0, "scope": name}
    return {"exit": 2}


# ------------------------------- the sealed value and the list of names

MAX_SEALED = 65536
JSON_DEPTH = 8
MEMBER_RE = re.compile(r"[a-z0-9_]{1,32}")
SESSION_RE = re.compile(r"ses-[a-z2-7]{12}")
HEX32_RE = re.compile(r"[0-9a-f]{32}")


def strict_json(text):
    """`(True, value)` for strict JSON: RFC 8259, the whole text one value,
    no member name twice in an object (after unescaping), no lone
    surrogate, at most 8 containers deep. Else `(False, None)`."""

    def pairs(items):
        names = [k for k, _ in items]
        if len(set(names)) != len(names):
            raise ValueError("a member name twice")
        return dict(items)

    def constant(_):
        raise ValueError("not JSON")

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        return False, None

    def walk(v):
        """The depth, or None for a lone surrogate."""
        if isinstance(v, str):
            return None if any("\ud800" <= c <= "\udfff" for c in v) else 0
        if isinstance(v, dict):
            parts = [walk(k) for k in v] + [walk(x) for x in v.values()]
        elif isinstance(v, list):
            parts = [walk(x) for x in v]
        else:
            return 0
        return None if None in parts else 1 + max(parts, default=0)

    depth = walk(value)
    if depth is None or depth > JSON_DEPTH:
        return False, None
    return True, value


def jstr(text):
    """A JSON string as the core writes it: `"` and `\\` escaped, `\\b`,
    `\\f`, `\\n`, `\\r`, `\\t`, other characters below U+0020 as `\\u00xx`,
    the rest as it is (Python's own escapes with `ensure_ascii=False`)."""
    return json.dumps(text, ensure_ascii=False)


def scope_json(scope):
    kind, ident = scope
    return {"scope": kind} if ident is None else {"scope": kind, "id": ident}


def description_ok(text):
    import unicodedata

    return len(text.encode("utf-8")) <= 256 and not any(unicodedata.category(c) in ("Cc", "Cf") for c in text)


def entry_service(entry):
    """An entry's service: its connection's, or its `service` member."""
    if ":" in entry["ref"]:
        return entry["ref"].split(":", 1)[0]
    return entry.get("service")


def names_list(entries, defaults):
    """credentials.md "The list of names": the table's rules, in the order
    the core applies them. Returns `{"entries", "defaults"}`."""

    def refuse(reason):
        raise Refused("malformed", reason)

    def members(v, required, optional):
        return isinstance(v, dict) and required <= set(v) <= required | optional

    if not (isinstance(entries, list) and isinstance(defaults, list)):
        refuse("the names list's entries and defaults are arrays")
    if len(entries) > 1024:
        refuse("the names list holds 0 to 1,024 entries")
    if len(defaults) > 256:
        refuse("the names list holds 0 to 256 defaults")
    out_entries = []
    for e in entries:
        shape = "a names-list entry has ref, description, scopes and, on a named value, service"
        if not members(e, {"ref", "description", "scopes"}, {"service"}):
            refuse(shape)
        if not (isinstance(e["ref"], str) and isinstance(e["description"], str) and isinstance(e["scopes"], list)):
            refuse(shape)
        if "service" in e and not isinstance(e["service"], str):
            refuse(shape)
        ref_reason = "a names-list entry's ref is a named value's or a connection's reference"
        try:
            kind = reference(e["ref"])
        except Refused:
            refuse(ref_reason)
        count = "a names-list entry's scopes are 1 to 64, each once"
        if len(e["scopes"]) > 64:
            refuse(count)
        scopes = []
        for sc in e["scopes"]:
            if not (
                members(sc, {"scope"}, {"id"})
                and isinstance(sc["scope"], str)
                and isinstance(sc.get("id", ""), str)
                and scope_ok(sc["scope"], sc.get("id"))
            ):
                refuse("a names-list entry's scope isn't a scope")
            scopes.append((sc["scope"], sc.get("id")))
        if kind == "names":
            refuse(ref_reason)
        if "service" in e and (kind != "value" or SERVICE_RE.fullmatch(e["service"]) is None):
            refuse("a names-list entry's service is on a named value only, by the service rule")
        if not description_ok(e["description"]):
            refuse("a description is 0 to 256 bytes with no control or format character")
        if not 1 <= len(scopes) <= 64 or len(set(scopes)) != len(scopes):
            refuse(count)
        if kind == "value" and len(scopes) != 1:
            refuse("a named value is in one scope")
        entry = {"ref": e["ref"]}
        if "service" in e:
            entry["service"] = e["service"]
        entry["description"] = e["description"]
        entry["scopes"] = scopes
        out_entries.append(entry)
    out_defaults = []
    for d in defaults:
        shape = "a default has service, ref and, for one project, project_id"
        if not members(d, {"service", "ref"}, {"project_id"}):
            refuse(shape)
        if not (isinstance(d["service"], str) and isinstance(d["ref"], str) and isinstance(d.get("project_id", ""), str)):
            refuse(shape)
        try:
            reference(d["ref"])
        except Refused:
            refuse("a default's ref is an entry's of its service")
        if SERVICE_RE.fullmatch(d["service"]) is None:
            refuse("a default's service is outside the service rule")
        if "project_id" in d and UUID4_RE.fullmatch(d["project_id"]) is None:
            refuse("a default's project_id is a lowercase UUID v4")
        out_defaults.append(dict(d))
    places = [(ascii_lower(e["ref"]), sc) for e in out_entries for sc in e["scopes"]]
    if len(set(places)) != len(places):
        refuse("two names-list entries with the same ref share a scope")
    for d in out_defaults:
        if not any(
            ascii_lower(e["ref"]) == ascii_lower(d["ref"])
            and entry_service(e) is not None
            and ascii_lower(entry_service(e)) == ascii_lower(d["service"])
            for e in out_entries
        ):
            refuse("a default's ref is an entry's of its service")
    targets = [(ascii_lower(d["service"]), d.get("project_id")) for d in out_defaults]
    if len(set(targets)) != len(targets):
        refuse("two defaults are for the same service and project")
    return {"entries": out_entries, "defaults": out_defaults}


def service_alone(names, service, project_id):
    """credentials.md "Lookup": the list's part of what a service alone
    means. Order 3 (the default for this project), order 5 (the default
    everywhere), and the service's credentials, each reference once: with no
    default, exactly one means that one."""

    def default(project):
        for d in names["defaults"]:
            if ascii_lower(d["service"]) == ascii_lower(service) and d.get("project_id") == project:
                return d["ref"]
        return None

    credentials = []
    for e in names["entries"]:
        own = entry_service(e)
        if own is not None and ascii_lower(own) == ascii_lower(service):
            if not any(ascii_lower(c) == ascii_lower(e["ref"]) for c in credentials):
                credentials.append(e["ref"])
    return {
        "project_default": default(project_id) if project_id is not None else None,
        "default": default(None),
        "credentials": credentials,
        "only": credentials[0] if len(credentials) == 1 else None,
    }


def has_name(names, word):
    """"A word with no `:` is a named value when the list has that name,
    else a service." """
    try:
        if reference(word) != "value":
            return False
    except Refused:
        return False
    return any(ascii_lower(e["ref"]) == ascii_lower(word) for e in names["entries"])


def sealed_value(text):
    """credentials.md "The two kinds": the sealed value's JSON read
    strictly, by the rules that need neither its reference nor its scope,
    in the order the core applies them. Returns its content."""

    def refuse(reason):
        raise Refused("malformed", reason)

    if len(text.encode("utf-8")) > MAX_SEALED:
        refuse("a sealed value is at most 65,536 bytes")
    ok, v = strict_json(text)
    if not ok:
        refuse("a sealed value isn't strict JSON")
    if not isinstance(v, dict):
        refuse("a sealed value is a JSON object")
    if not (type(v.get("v")) is int and v["v"] == 1):
        refuse("a sealed value's v is 1")
    kind = v.get("kind")
    exactly = "a sealed value has exactly its kind's members"
    if kind == "value":
        if not {"v", "kind", "value"} <= set(v) <= {"v", "kind", "value", "sessions"}:
            refuse(exactly)
        value = v["value"]
        if not isinstance(value, str) or value == "" or "\0" in value:
            refuse("a value is a string of at least 1 byte with no NUL")
        content = {"kind": "value", "value": value}
    elif kind == "connection":
        if not {"v", "kind", "public", "secret"} <= set(v) <= {"v", "kind", "public", "secret", "sessions"}:
            refuse(exactly)
        public, secret = v["public"], v["secret"]
        if not (isinstance(public, dict) and isinstance(secret, dict)):
            refuse("public and secret are JSON objects")
        if len(public) > 16 or len(secret) > 16:
            refuse("public and secret each hold 0 to 16 members")
        value_rule = "a member's value is a string of 1 to 4,096 bytes"
        if any(not isinstance(x, str) for x in list(public.values()) + list(secret.values())):
            refuse(value_rule)
        for part in (public, secret):
            if any(MEMBER_RE.fullmatch(n) is None for n in part):
                refuse("a member's name is 1 to 32 of [a-z0-9_], there once")
            if any(not 1 <= len(x.encode("utf-8")) <= 4096 for x in part.values()):
                refuse(value_rule)
        if "base_url" in public:
            if not base_url_ok(public["base_url"]):
                refuse("a connection's base_url is outside the base-URL rule")
            if "api_key" not in secret:
                refuse("a connection with a base_url has an api_key")
        if "api_key" in secret and not key_ok(secret["api_key"]):
            refuse("a connection's api_key is outside the key rule")
        content = {"kind": "connection", "public": dict(sorted(public.items())), "secret": dict(sorted(secret.items()))}
    elif kind == "names":
        if set(v) != {"v", "kind", "entries", "defaults"}:
            refuse(exactly)
        return {"kind": "names", **names_list(v["entries"], v["defaults"])}
    else:
        refuse("a sealed value's kind is value, connection or names")
    if "sessions" in v:
        ids = v["sessions"]
        if not (
            isinstance(ids, list)
            and 1 <= len(ids) <= 32
            and all(isinstance(i, str) and SESSION_RE.fullmatch(i) for i in ids)
            and len(set(ids)) == len(ids)
        ):
            refuse("sessions is 1 to 32 session ids, each once")
        content["sessions"] = ids
    return content


def sealed_check(content, ref, scope_kind):
    """What the row named `ref` in a scope of `scope_kind` may hold. A
    builder refuses the rest as `malformed`, a reader as `mismatch`."""

    def refuse(reason):
        raise Refused("malformed", reason)

    kind = reference(ref)
    if content["kind"] != kind:
        refuse("the sealed value's kind isn't its reference's")
    if "sessions" in content and scope_kind != "host":
        refuse("only a row in a host scope carries sessions")
    if kind == "names" and scope_kind != "global":
        refuse("the names list is a row of the global scope")
    if kind == "connection" and ascii_lower(ref.split(":", 1)[0]) == "agora":
        if HEX32_RE.fullmatch(content["public"].get("app_id", "")) is None:
            refuse("an Agora connection's app_id is 32 lowercase hex")
        if "certificate" in content["secret"] and HEX32_RE.fullmatch(content["secret"]["certificate"]) is None:
            refuse("an Agora connection's certificate is 32 lowercase hex")


def sealed_json(content):
    """The sealed value's JSON as the core's builder writes it: no white
    space, the members in the design's order, those of `public` and
    `secret` by name."""

    def obj(pairs):
        return "{" + ",".join(jstr(k) + ":" + v for k, v in pairs) + "}"

    def arr(items):
        return "[" + ",".join(items) + "]"

    pairs = [("v", "1"), ("kind", jstr(content["kind"]))]
    if content["kind"] == "value":
        pairs.append(("value", jstr(content["value"])))
    elif content["kind"] == "connection":
        for part in ("public", "secret"):
            pairs.append((part, obj((k, jstr(v)) for k, v in sorted(content[part].items()))))
    else:
        entries = []
        for e in content["entries"]:
            fields = [("ref", jstr(e["ref"]))]
            if "service" in e:
                fields.append(("service", jstr(e["service"])))
            fields.append(("description", jstr(e["description"])))
            fields.append(
                (
                    "scopes",
                    arr(
                        obj([("scope", jstr(k))] + ([] if i is None else [("id", jstr(i))]))
                        for k, i in e["scopes"]
                    ),
                )
            )
            entries.append(obj(fields))
        defaults = []
        for d in content["defaults"]:
            fields = [("service", jstr(d["service"])), ("ref", jstr(d["ref"]))]
            if "project_id" in d:
                fields.append(("project_id", jstr(d["project_id"])))
            defaults.append(obj(fields))
        pairs += [("entries", arr(entries)), ("defaults", arr(defaults))]
    if "sessions" in content:
        pairs.append(("sessions", arr(jstr(i) for i in content["sessions"])))
    text = obj(pairs)
    if len(text.encode("utf-8")) > MAX_SEALED:
        raise Refused("malformed", "a sealed value is at most 65,536 bytes")
    assert sealed_value(text) == content, text
    return text


def content_vector(content):
    """A content as the vectors show it: a scope as `{"scope", "id"?}`."""
    if content["kind"] != "names":
        return content
    return {
        "kind": "names",
        "entries": [dict(e, scopes=[scope_json(sc) for sc in e["scopes"]]) for e in content["entries"]],
        "defaults": content["defaults"],
    }


def named_value(value):
    return {"kind": "value", "value": value}


# --------------------------------------------------------- the vectors


def ed25519_public(seed):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return (
        ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def ed25519_sign(seed, message):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


ACCOUNT = "acct-1"
SIGNER = "mgr-1"
SIGNER_SECRET = b"\x55" * 32
DEVICE_ID = "dev-1"
DEVICE_SECRET = b"\x11" * 32
INDEX_KEY = b"\x12" * 32
INDEX_KID = "1d2e3f40"
REPO_KEY = "github.com/agora-build/dialf"
HOST_ID = DEVICE_ID
PROJECT_ID = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3"
# The four scopes of the vectors, by kind.
SCOPE_IDS = {"global": None, "host": HOST_ID, "project": PROJECT_ID, "repo": REPO_KEY}
SCOPE_KEYS = {
    "global": (b"\x13" * 32, "2a3b4c5d"),
    "repo": (b"\x14" * 32, "3c4d5e6f"),
    "host": (b"\x16" * 32, "5e6f7081"),
    "project": (b"\x17" * 32, "6f708192"),
}
# The repo's next scope key (a rotation's), granted in the reads' kid case.
NEXT_REPO_KEY = (b"\x15" * 32, "4d5e6f70")
MANIFEST_COUNTERS = {"global": 3, "repo": 5}
DIR_COUNTER = 7

# The committed device list a host reads signers from.
MEMBER_SECRETS = {
    "mgr-1": ("p256", SIGNER_SECRET, "native", ["control", "manage", "view"], "current"),
    "mgr-ed": ("ed25519", b"\x57" * 32, "native", ["control", "manage", "view"], "current"),
    "viewer-1": ("p256", b"\x58" * 32, "native", ["control", "view"], "current"),
    "mgr-old": ("p256", b"\x56" * 32, "native", ["control", "manage", "view"], "removed"),
    "svc-1": ("p256", b"\x59" * 32, "service", ["service"], "current"),
}
ABSENT = ("mgr-new", b"\x5a" * 32)


def members_model():
    out = {}
    for device_id, (alg, secret, kind, roles, state) in MEMBER_SECRETS.items():
        pub = p256_public(secret) if alg == "p256" else ed25519_public(secret)
        out[device_id] = {"alg": alg, "pub": pub, "kind": kind, "roles": roles, "state": state}
    return out


def sign_as(device_id, statement):
    alg, secret = MEMBER_SECRETS[device_id][0], MEMBER_SECRETS[device_id][1]
    return p256_sign(secret, statement) if alg == "p256" else ed25519_sign(secret, statement)


def sign(statement):
    return p256_sign(SIGNER_SECRET, statement)


def build():
    self_check()
    members = members_model()
    device_pub = x25519_public(DEVICE_SECRET)
    context = {"account": ACCOUNT, "device_id": DEVICE_ID, "device_pub": device_pub}
    scopes = {kind: scope_hmac(INDEX_KEY, kind, ident) for kind, ident in SCOPE_IDS.items()}
    rows_in = [
        ("global", "ANTHROPIC_API_KEY", 2, "sk-ant-test-global"),
        ("global", "OPENAI_API_KEY", 1, "sk-openai-test-global"),
        ("repo", "ANTHROPIC_API_KEY", 3, "sk-ant-test-dialf"),
        ("repo", "ANTHROPIC_BASE_URL", 1, "https://gateway.example.com/anthropic"),
    ]

    def make_row(i, scope, name, version, value, row_scope=None):
        key, kid = SCOPE_KEYS[scope]
        nhmac = name_hmac(INDEX_KEY, scopes[scope], name)
        v_nonce = bytes([0xA0 + i]) * 24
        n_nonce = bytes([0xB0 + i]) * 24
        v_aad = value_aad(ACCOUNT, scopes[scope], kid, nhmac, version)
        n_aad = name_aad(ACCOUNT, scopes[scope], kid, nhmac, version)
        sealed = sealed_json(named_value(value))
        sealed_check(sealed_value(sealed), name, scope)
        v_c1 = c1(kid, key, v_nonce, sealed.encode("utf-8"), v_aad)
        n_c1 = c1(kid, key, n_nonce, name.encode("utf-8"), n_aad)
        statement = row_statement(
            ACCOUNT, SIGNER, row_scope or scopes[scope], kid, nhmac, version, ct_hash(v_c1), ct_hash(n_c1)
        )
        payload = base64.b64decode(v_c1.split(".", 2)[2])
        assert xchacha_open(key, payload[:24], payload[24:], v_aad) == sealed.encode()
        return {
            "scope": scope,
            "name": name,
            "version": version,
            "value": value,
            "sealed": sealed,
            "name_hmac": nhmac.hex(),
            "value_nonce": v_nonce.hex(),
            "value_aad": v_aad.hex(),
            "value_c1": v_c1,
            "ct_hash": ct_hash(v_c1).hex(),
            "name_nonce": n_nonce.hex(),
            "name_aad": n_aad.hex(),
            "name_c1": n_c1,
            "name_ct_hash": ct_hash(n_c1).hex(),
            "statement": statement.hex(),
            "signature": sign(statement).hex(),
        }

    rows = [make_row(i, *r) for i, r in enumerate(rows_in)]
    by_scope = {"global": [], "repo": []}
    for r in rows:
        by_scope[r["scope"]].append(
            (bytes.fromhex(r["name_hmac"]), r["version"], bytes.fromhex(r["ct_hash"]))
        )

    manifests, manifest_bytes = [], {}
    for scope in ("global", "repo"):
        _, kid = SCOPE_KEYS[scope]
        statement = manifest_statement(
            ACCOUNT, SIGNER, scopes[scope], kid, MANIFEST_COUNTERS[scope], by_scope[scope]
        )
        manifest_bytes[scope] = statement
        manifests.append(
            {
                "scope": scope,
                "kid": kid,
                "counter": MANIFEST_COUNTERS[scope],
                "entries": [
                    {"name_hmac": e[0].hex(), "version": e[1], "ct_hash": e[2].hex()}
                    for e in sorted(by_scope[scope], key=lambda e: e[0])
                ],
                "statement": statement.hex(),
                "manifest_hash": sha256(statement).hex(),
                "signature": sign(statement).hex(),
            }
        )

    def pins(repo_kid=None, repo_bytes=None, repo_counter=None):
        out = []
        for s in ("global", "repo"):
            kid = SCOPE_KEYS[s][1]
            counter = MANIFEST_COUNTERS[s]
            mbytes = manifest_bytes[s]
            if s == "repo":
                kid = repo_kid or kid
                counter = repo_counter or counter
                mbytes = repo_bytes or mbytes
            out.append((scopes[s], counter, sha256(mbytes), kid))
        return out

    dir_entries = pins()
    directory = directory_statement(ACCOUNT, SIGNER, DIR_COUNTER, INDEX_KID, dir_entries)
    directory_vector = {
        "counter": DIR_COUNTER,
        "index_kid": INDEX_KID,
        "entries": [
            {"scope_hmac": s.hex(), "manifest_counter": c, "manifest_hash": h.hex(), "kid": k}
            for s, c, h, k in sorted(dir_entries, key=lambda e: e[0])
        ],
        "statement": directory.hex(),
        "signature": sign(directory).hex(),
    }

    grants, grant_bytes = [], {}
    grants_in = [
        ("index", INDEX_KID, b"", INDEX_KEY, b"\xe1" * 32),
        ("scope", SCOPE_KEYS["global"][1], scopes["global"], SCOPE_KEYS["global"][0], b"\xe2" * 32),
        ("scope", SCOPE_KEYS["repo"][1], scopes["repo"], SCOPE_KEYS["repo"][0], b"\xe3" * 32),
        ("scope", NEXT_REPO_KEY[1], scopes["repo"], NEXT_REPO_KEY[0], b"\xe4" * 32),
    ]
    for kind, kid, scope, key, ikm_e in grants_in:
        info = grant_info(ACCOUNT, kind, DEVICE_ID, device_pub, kid, scope)
        encapped, ciphertext = hpke_seal(device_pub, info, key, ikm_e)
        assert hpke_open(DEVICE_SECRET, encapped, ciphertext, info) == key
        sealed = sealed_hash(encapped, ciphertext)
        statement = grant_statement(
            ACCOUNT, SIGNER, kind, DEVICE_ID, device_pub, kid, scope, DIR_COUNTER, sealed
        )
        grant_bytes[kid] = (statement, sealed)
        grants.append(
            {
                "type": kind,
                "kid": kid,
                "scope_hmac": scope.hex(),
                "key": key.hex(),
                "ikm_e": ikm_e.hex(),
                "info": info.hex(),
                "encapped_key": encapped.hex(),
                "ciphertext": ciphertext.hex(),
                "sealed_hash": sealed.hex(),
                "dir_counter": DIR_COUNTER,
                "statement": statement.hex(),
                "signature": sign(statement).hex(),
            }
        )

    # Every valid statement is accepted by the reader written here.
    for r in rows:
        verify_statement(members, "row", bytes.fromhex(r["statement"]), bytes.fromhex(r["signature"]),
                         dict(context, value_c1=r["value_c1"]))
    for m in manifests:
        verify_statement(members, "manifest", bytes.fromhex(m["statement"]), bytes.fromhex(m["signature"]), context)
    verify_statement(members, "directory", directory, sign(directory), context)
    for g in grants:
        verify_statement(members, "grant", bytes.fromhex(g["statement"]), bytes.fromhex(g["signature"]), context)

    refusals, at_cap = build_refusals(members, context, scopes, rows, by_scope, manifest_bytes, dir_entries, grant_bytes,
                              device_pub)
    reads = build_reads(members, context, scopes, rows, by_scope, manifest_bytes, pins, directory, grants)
    floor = build_floor(scopes, pins, directory)

    remotes = [
        "git@github.com:Agora-Build/DialF.git",
        "https://github.com/Agora-Build/DialF",
        "ssh://git@github.com:22/Agora-Build/DialF.git",
        "https://user:pass@github.com/Agora-Build/DialF.git/",
    ]
    remote_cases = []
    for url in remotes:
        key = project_key_of_remote(url)
        assert key == REPO_KEY
        remote_cases.append(
            {"remote": url, "label": remote_label(url), "repo_key": key,
             "scope_hmac": scope_hmac(INDEX_KEY, "repo", key).hex()}
        )

    return {
        "schema": "atem-cred-vectors-v1",
        "about": (
            "Account Credentials (designs/e2e-encryption.md \"Credentials formats (build step 5)\", "
            "Atem #236). All bytes are lowercase hex unless the field is a c1. text, a name or a URL. "
            "Generated by scripts/gen-cred-vectors.py, which first reproduces the Rust code's own "
            "known answers; every expectation (refusal classes, reads, floors, resolutions) is "
            "derived by the reader and rules written in the script. Signatures are RFC 6979 with "
            "low S: the p256 crate reproduces them byte for byte; CryptoKit's are randomized, so "
            "Swift checks they verify. The HPKE seals' ephemeral keys are DeriveKeyPair(ikm_e). "
            "Statements carry a `signer` field: any current manager by the device list may sign "
            "(owner decision 2026-12-13)."
        ),
        "inputs": {
            "account": ACCOUNT,
            "signer": SIGNER,
            "signer_p256_secret": SIGNER_SECRET.hex(),
            "device_id": DEVICE_ID,
            "device_x25519_secret": DEVICE_SECRET.hex(),
            "index_key": INDEX_KEY.hex(),
            "index_kid": INDEX_KID,
            "repo_key": REPO_KEY,
            "host_id": HOST_ID,
            "project_id": PROJECT_ID,
            "scope_keys": {s: {"key": k.hex(), "kid": kid} for s, (k, kid) in SCOPE_KEYS.items()},
            "next_repo_scope_key": {"key": NEXT_REPO_KEY[0].hex(), "kid": NEXT_REPO_KEY[1]},
            "counter_max": str(COUNTER_MAX),
            "device_list": [
                {
                    "device_id": d,
                    "kind": kind,
                    "alg": alg,
                    "secret": secret.hex(),
                    "pub": members[d]["pub"].hex(),
                    "roles": roles,
                    "state": state,
                }
                for d, (alg, secret, kind, roles, state) in MEMBER_SECRETS.items()
            ],
            "absent_signer": {"device_id": ABSENT[0], "p256_secret": ABSENT[1].hex()},
        },
        "derived": {
            "signer_pub": members[SIGNER]["pub"].hex(),
            "device_pub": device_pub.hex(),
            "i_name": i_name(INDEX_KEY).hex(),
            "i_scope": i_scope(INDEX_KEY).hex(),
            **{f"scope_input_{kind}": scope_input(kind, ident).hex() for kind, ident in SCOPE_IDS.items()},
            **{f"scope_hmac_{kind}": scope_hmac(INDEX_KEY, kind, ident).hex() for kind, ident in SCOPE_IDS.items()},
        },
        "remotes": {
            "same_scope": remote_cases,
            "label_is_never_hashed": {
                "label": "github.com/Agora-Build/DialF",
                "scope_hmac_if_hashed": hmac256(
                    i_scope(INDEX_KEY), enc(["repo", "github.com/Agora-Build/DialF"])
                ).hex(),
            },
            "no_scope": ["local:DialF", "local:scratch"],
        },
        "scopes": build_scopes(),
        "references": build_references(scopes),
        "sealed_values": build_sealed(scopes),
        "names_list": build_names_list(),
        "names": {
            "valid": ["A", "OPENAI_API_KEY", "a.b-c_d", "9lives", "x" * 64],
            "invalid": ["", "_lead", ".env", "-x", "x" * 65, "has space", "café", "a/b", "a\nb"],
            "same_hmac": {
                "scope": "repo",
                "spellings": ["OpenAI_API_Key", "OPENAI_API_KEY", "openai_api_key"],
                "name_hmac": name_hmac(INDEX_KEY, scopes["repo"], "openai_api_key").hex(),
            },
            "per_scope": {
                "name": "OPENAI_API_KEY",
                "global": name_hmac(INDEX_KEY, scopes["global"], "OPENAI_API_KEY").hex(),
                "repo": name_hmac(INDEX_KEY, scopes["repo"], "OPENAI_API_KEY").hex(),
            },
        },
        "rows": rows,
        "manifests": manifests,
        "directory": directory_vector,
        "grants": grants,
        "refusals": refusals,
        "at_cap": at_cap,
        "reads": reads,
        "floor": floor,
        "resolve_anthropic": build_resolve_cases(),
        "resolve_openai": build_openai_cases(),
        "cred_get": build_get_cases(),
    }


def build_scopes():
    """credentials.md "Scopes and keys" and "Lookup": the ids a scope takes,
    and the order a lookup reads them in."""
    invalid = [
        ("global", "x"),
        ("host", None),
        ("host", ""),
        ("host", "has space"),
        ("host", "h" * 129),
        ("project", None),
        ("project", REPO_KEY),
        ("project", PROJECT_ID.upper()),
        ("project", PROJECT_ID.replace("-4b8a-", "-1b8a-")),
        ("repo", None),
        ("repo", ""),
        ("repo", "local:scratch"),
        ("repo", "github.com/Agora-Build/DialF"),
        ("Global", None),
        ("account", "x"),
    ]
    for kind, ident in invalid:
        assert not scope_ok(kind, ident), (kind, ident)
    orders = [
        {"repo": REPO_KEY, "project": PROJECT_ID, "host": HOST_ID},
        {"repo": REPO_KEY, "project": None, "host": HOST_ID},
        {"repo": None, "project": PROJECT_ID, "host": HOST_ID},
        {"repo": "local:scratch", "project": None, "host": HOST_ID},
        {"repo": REPO_KEY, "project": None, "host": None},
        {"repo": None, "project": None, "host": None},
    ]
    for o in orders:
        o["order"] = [
            {"scope": kind, "id": o[kind]}
            for kind in ("repo", "project", "host")
            if o[kind] is not None and not (kind == "repo" and o[kind].startswith("local:"))
        ] + [{"scope": "global"}]
    return {
        "invalid": [{"scope": kind} if ident is None else {"scope": kind, "id": ident} for kind, ident in invalid],
        "order": orders,
    }


def build_references(scopes):
    """credentials.md "The two kinds": a reference's kind, its refusals, and
    `name_hmac` over the whole reference in ASCII lowercase."""
    valid = [
        "OPENAI_API_KEY",
        "a.b-c_d",
        "Agora:Astation dev",
        "Agora:Playground",
        "OpenRouter:work",
        "Fish Audio:Demo page",
        "open-router.ai:a:b",
        "Agora:Caf\u00e9",
        "Agora:\u58f0\u7f51",
        "S" * 32 + ":" + "n" * 64,
        "atem.names",
        "Atem.Names",
        "ATEM.NAMES",
        "atem.names:x",
    ]
    invalid = [
        "",
        "has space",
        "_lead",
        "x" * 65,
        ":name",
        " Agora:x",
        "Agora :x",
        ".Agora:x",
        "Caf\u00e9:x",
        "S" * 33 + ":x",
        "Agora:",
        "Agora: x",
        "Agora:x ",
        "Agora:a\nb",
        "Agora:a\u200bb",
        "Agora:Cafe\u0301",
        "Agora:" + "n" * 65,
    ]
    valid_cases = []
    for ref in valid:
        kind = reference(ref)
        case = {"ref": ref, "kind": kind, "lower": ascii_lower(ref),
                "name_hmac": name_hmac(INDEX_KEY, scopes["repo"], ref).hex()}
        if kind == "connection":
            case["service"] = ref.split(":", 1)[0]
        valid_cases.append(case)
    invalid_cases = []
    for ref in invalid:
        try:
            reference(ref)
        except Refused as r:
            assert r.cls == "malformed"
            invalid_cases.append({"ref": ref, "reason": r.reason})
        else:
            raise AssertionError(f"{ref!r} is a reference")
    spellings = ["Agora:Astation dev", "AGORA:Astation dev", "agora:Astation dev"]
    hmacs = {name_hmac(INDEX_KEY, scopes["repo"], x) for x in spellings}
    assert len(hmacs) == 1
    # Only ASCII letters fold: another case of a non-ASCII letter is another name.
    assert name_hmac(INDEX_KEY, scopes["repo"], "Agora:CAF\u00c9") != name_hmac(INDEX_KEY, scopes["repo"], "Agora:CAF\u00e9")
    return {
        "valid": valid_cases,
        "invalid": invalid_cases,
        "same_hmac": {"scope": "repo", "spellings": spellings, "name_hmac": hmacs.pop().hex()},
        "not_the_same": {
            "scope": "repo",
            "refs": ["Agora:CAF\u00c9", "Agora:CAF\u00e9"],
            "name_hmacs": [name_hmac(INDEX_KEY, scopes["repo"], x).hex() for x in ("Agora:CAF\u00c9", "Agora:CAF\u00e9")],
        },
    }


SESSION_A = "ses-abcdefghij23"
SESSION_B = "ses-zyxwvutsrq76"
OTHER_PROJECT_ID = "9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e"
APP_ID = "0123456789abcdef0123456789abcdef"
CERTIFICATE = "fedcba9876543210fedcba9876543210"


def build_sealed(scopes):
    """credentials.md "The two kinds": what a row's value `c1.` text holds.
    `valid`: a content, where it is, and the JSON the builder writes for
    it. `reads_as`: other spellings of a JSON that read as the same
    content. `invalid`: what the reader refuses whatever the row.
    `refused_for`: a JSON that reads, in a row that may not hold it (a
    builder refuses it `malformed`, a reader `mismatch`, exit 6). `rows`:
    known answers of the seal, one of each kind beside the named values of
    `rows`."""
    agora = {"kind": "connection", "public": {"app_id": APP_ID}, "secret": {"certificate": CERTIFICATE}}
    open_router = {
        "kind": "connection",
        "public": {"base_url": "https://openrouter.ai/api/v1"},
        "secret": {"api_key": "sk-or-v1-test"},
    }
    valid_in = [
        ("ANTHROPIC_API_KEY", "global", named_value("sk-ant-test-global")),
        ("PEM", "repo", named_value("-----BEGIN KEY-----\nMIIB\"\\/\t\u00e9\U0001f600\x7f\x01\n-----END KEY-----\n")),
        ("ONE_BYTE", "project", named_value("x")),
        ("Agora:Astation dev", "project", agora),
        ("agora:No certificate", "global", {"kind": "connection", "public": {"app_id": APP_ID}, "secret": {}}),
        ("OpenRouter:work", "repo", open_router),
        ("Fish Audio:Demo page", "global",
         {"kind": "connection", "public": {"region": "us", "account": "demo"}, "secret": {"token": "t-1", "api_key": "fa-key"}}),
        ("Empty:none", "host", {"kind": "connection", "public": {}, "secret": {}}),
        ("Sixteen:members", "global",
         {"kind": "connection", "public": {f"m{i:02d}": "v" for i in range(16)},
          "secret": {"n" * 32: "s" * 4096}}),
        ("SESSION_KEY", "host", dict(named_value("sk-session"), sessions=[SESSION_B, SESSION_A])),
        ("OpenRouter:one session", "host", dict(open_router, sessions=[SESSION_A])),
        ("atem.names", "global", {"kind": "names", "entries": [], "defaults": []}),
    ]
    valid = []
    for ref, scope, content in valid_in:
        text = sealed_json(content)
        sealed_check(sealed_value(text), ref, scope)
        valid.append({"ref": ref, "scope": scope_json((scope, SCOPE_IDS[scope])), "content": content_vector(content),
                      "json": text})

    reads_as = [
        ' {\n\t"value" : "a\\u0062\\/\\n" ,\r "kind" : "value" , "v" : 1 } ',
        '{"sessions":["' + SESSION_A + '"],"secret":{"b":"2","a":"1"},"public":{},"kind":"connection","v":1}',
        '{"v":1,"kind":"value","value":"\\ud83d\\ude00"}',
        '{"defaults":[],"entries":[{"scopes":[{"scope":"global"}],"description":"","ref":"NAME"}],"kind":"names","v":1}',
    ]
    reads_as_cases = []
    for text in reads_as:
        content = sealed_value(text)
        assert sealed_json(content) != text
        reads_as_cases.append({"json": text, "content": content_vector(content), "written": sealed_json(content)})

    seventeen = ",".join(f'"m{i}":"x"' for i in range(17))
    invalid = [
        '{"v":1,"kind":"value","value":"x"',
        '{"v":1,"kind":"value","value":"x"} x',
        '{"v":1,"kind":"value","value":"x","value":"y"}',
        '{"v":1,"kind":"value","value":"x","v":1}',
        '{"v":1,"kind":"value","value":"\\ud83d"}',
        '{"v":1,"kind":"value","value":"a\nb"}',
        "{'v':1,'kind':'value','value':'x'}",
        '"x"',
        '["v",1]',
        '{"kind":"value","value":"x"}',
        '{"v":2,"kind":"value","value":"x"}',
        '{"v":1.0,"kind":"value","value":"x"}',
        '{"v":"1","kind":"value","value":"x"}',
        '{"v":true,"kind":"value","value":"x"}',
        '{"v":1,"value":"x"}',
        '{"v":1,"kind":"Value","value":"x"}',
        '{"v":1,"kind":"secret","value":"x"}',
        '{"v":1,"kind":["value"],"value":"x"}',
        '{"v":1,"kind":"value"}',
        '{"v":1,"kind":"value","value":"x","note":"y"}',
        '{"v":1,"kind":"value","public":{},"secret":{}}',
        '{"v":1,"kind":"connection","public":{}}',
        '{"v":1,"kind":"connection","public":{},"secret":{},"value":"x"}',
        '{"v":1,"kind":"names","entries":[]}',
        '{"v":1,"kind":"names","entries":[],"defaults":[],"sessions":["' + SESSION_A + '"]}',
        '{"v":1,"kind":"value","value":""}',
        '{"v":1,"kind":"value","value":"a\\u0000b"}',
        '{"v":1,"kind":"value","value":7}',
        '{"v":1,"kind":"value","value":null}',
        '{"v":1,"kind":"connection","public":[],"secret":{}}',
        '{"v":1,"kind":"connection","public":{},"secret":"x"}',
        '{"v":1,"kind":"connection","public":{' + seventeen + '},"secret":{}}',
        '{"v":1,"kind":"connection","public":{},"secret":{' + seventeen + "}}",
        '{"v":1,"kind":"connection","public":{"App_Id":"x"},"secret":{}}',
        '{"v":1,"kind":"connection","public":{"":"x"},"secret":{}}',
        '{"v":1,"kind":"connection","public":{"a-b":"x"},"secret":{}}',
        '{"v":1,"kind":"connection","public":{},"secret":{"' + "n" * 33 + '":"x"}}',
        '{"v":1,"kind":"connection","public":{"a":""},"secret":{}}',
        '{"v":1,"kind":"connection","public":{"a":1},"secret":{}}',
        '{"v":1,"kind":"connection","public":{},"secret":{"a":null}}',
        '{"v":1,"kind":"connection","public":{},"secret":{"a":{"b":"c"}}}',
        '{"v":1,"kind":"connection","public":{"a":"' + "v" * 4097 + '"},"secret":{}}',
        '{"v":1,"kind":"connection","public":{"base_url":"http://openrouter.ai/api/v1"},"secret":{"api_key":"k"}}',
        '{"v":1,"kind":"connection","public":{"base_url":"https://127.0.0.1/v1"},"secret":{"api_key":"k"}}',
        '{"v":1,"kind":"connection","public":{"base_url":"https://openrouter.ai/api/v1"},"secret":{}}',
        '{"v":1,"kind":"connection","public":{},"secret":{"api_key":"a b"}}',
        '{"v":1,"kind":"connection","public":{},"secret":{"api_key":"k\u00e9y"}}',
        '{"v":1,"kind":"value","value":"x","sessions":[]}',
        '{"v":1,"kind":"value","value":"x","sessions":"' + SESSION_A + '"}',
        '{"v":1,"kind":"value","value":"x","sessions":["' + SESSION_A + '","' + SESSION_A + '"]}',
        '{"v":1,"kind":"value","value":"x","sessions":["ses-ABCDEFGHIJ23"]}',
        '{"v":1,"kind":"value","value":"x","sessions":["ses-abcdefghij2"]}',
        '{"v":1,"kind":"value","value":"x","sessions":[1]}',
        '{"v":1,"kind":"connection","public":{},"secret":{},"sessions":['
        + ",".join(f'"ses-aaaaaaaaaa{chr(97 + i // 26)}{chr(97 + i % 26)}"' for i in range(33)) + "]}",
    ]
    invalid_cases = []
    for text in invalid:
        try:
            sealed_value(text)
        except Refused as r:
            assert r.cls == "malformed"
            invalid_cases.append({"json": text, "reason": r.reason})
        else:
            raise AssertionError(f"{text!r} is a sealed value")
    assert len({c["reason"] for c in invalid_cases}) == 14

    for_session = sealed_json(dict(named_value("sk-session"), sessions=[SESSION_A]))
    refused_in = [
        ("OpenRouter:work", "global", sealed_json(named_value("x"))),
        ("atem.names", "global", sealed_json(named_value("x"))),
        ("NAME", "global", sealed_json(open_router)),
        ("NAME", "global", sealed_json({"kind": "names", "entries": [], "defaults": []})),
        ("Atem.Names", "global", sealed_json(open_router)),
        ("NAME", "global", for_session),
        ("NAME", "project", for_session),
        ("NAME", "repo", for_session),
        ("atem.names", "host", sealed_json({"kind": "names", "entries": [], "defaults": []})),
        ("atem.names", "repo", sealed_json({"kind": "names", "entries": [], "defaults": []})),
        ("Agora:dev", "global", sealed_json(open_router)),
        ("agora:dev", "global", sealed_json({"kind": "connection", "public": {"app_id": APP_ID.upper()}, "secret": {}})),
        ("AGORA:dev", "global", sealed_json({"kind": "connection", "public": {"app_id": APP_ID[:31]}, "secret": {}})),
        ("Agora:dev", "global",
         sealed_json({"kind": "connection", "public": {"app_id": APP_ID}, "secret": {"certificate": "none"}})),
    ]
    refused_cases = []
    for ref, scope, text in refused_in:
        try:
            sealed_check(sealed_value(text), ref, scope)
        except Refused as r:
            assert r.cls == "malformed"
            refused_cases.append({"ref": ref, "scope": scope_json((scope, SCOPE_IDS[scope])), "json": text,
                                  "reason": r.reason})
        else:
            raise AssertionError(f"{ref!r} in {scope} holds {text!r}")
    assert len({c["reason"] for c in refused_cases}) == 5

    # The bound is on the JSON as written: 33 bytes around a value.
    fits = sealed_json(named_value("x" * (MAX_SEALED - 33)))
    assert len(fits) == MAX_SEALED
    for over in (named_value("x" * (MAX_SEALED - 32)), named_value("\n" * (MAX_SEALED // 2))):
        try:
            sealed_json(over)
        except Refused as r:
            assert r.reason == "a sealed value is at most 65,536 bytes"
        else:
            raise AssertionError("over the bound")

    rows = []
    rows_in = [
        ("project", "Agora:Astation dev", 2, agora),
        ("host", "OpenRouter:one session", 1, dict(open_router, sessions=[SESSION_A])),
        ("global", "atem.names", 4,
         {"kind": "names",
          "entries": [{"ref": "Agora:Astation dev", "description": "Test calls for Astation",
                       "scopes": [("project", PROJECT_ID)]}],
          "defaults": [{"service": "Agora", "ref": "Agora:Astation dev"}]}),
    ]
    for i, (scope, ref, version, content) in enumerate(rows_in):
        key, kid = SCOPE_KEYS[scope]
        nhmac = name_hmac(INDEX_KEY, scopes[scope], ref)
        v_nonce = bytes([0xD0 + i]) * 24
        n_nonce = bytes([0xD8 + i]) * 24
        v_aad = value_aad(ACCOUNT, scopes[scope], kid, nhmac, version)
        n_aad = name_aad(ACCOUNT, scopes[scope], kid, nhmac, version)
        text = sealed_json(content)
        sealed_check(sealed_value(text), ref, scope)
        rows.append(
            {
                "scope": scope_json((scope, SCOPE_IDS[scope])),
                "ref": ref,
                "version": version,
                "kid": kid,
                "key": key.hex(),
                "name_hmac": nhmac.hex(),
                "content": content_vector(content),
                "json": text,
                "value_nonce": v_nonce.hex(),
                "value_c1": c1(kid, key, v_nonce, text.encode("utf-8"), v_aad),
                "name_nonce": n_nonce.hex(),
                "name_c1": c1(kid, key, n_nonce, ref.encode("utf-8"), n_aad),
            }
        )
    # A row whose value isn't a sealed value's JSON at all: an integrity failure.
    key, kid = SCOPE_KEYS["global"]
    nhmac = name_hmac(INDEX_KEY, scopes["global"], "BARE")
    bare = {
        "scope": {"scope": "global"},
        "ref": "BARE",
        "version": 1,
        "kid": kid,
        "key": key.hex(),
        "name_hmac": nhmac.hex(),
        "value_c1": c1(kid, key, b"\xdf" * 24, b"sk-ant-bare", value_aad(ACCOUNT, scopes["global"], kid, nhmac, 1)),
        "class": "mismatch",
        "reason": "a sealed value isn't strict JSON",
    }
    return {
        "valid": valid,
        "reads_as": reads_as_cases,
        "invalid": invalid_cases,
        "refused_for": refused_cases,
        "bound": {"bytes": MAX_SEALED, "value_bytes_that_fit": MAX_SEALED - 33},
        "rows": rows,
        "not_sealed_json": bare,
    }


def build_names_list():
    """credentials.md "The list of names" and the list's part of "Lookup"."""
    project, other = ("project", PROJECT_ID), ("project", OTHER_PROJECT_ID)
    glob, host, repo = ("global", None), ("host", HOST_ID), ("repo", REPO_KEY)
    names = {
        "kind": "names",
        "entries": [
            {"ref": "Agora:Astation dev", "description": "Test calls for Astation", "scopes": [project, glob]},
            {"ref": "Agora:Playground", "description": "", "scopes": [other]},
            {"ref": "FISH_AUDIO_API_KEY", "service": "Fish Audio", "description": "Voices for the demo page",
             "scopes": [glob]},
            {"ref": "fish_audio_api_key", "service": "Fish Audio", "description": "The project's own", "scopes": [project]},
            {"ref": "OpenRouter:work", "description": "\u58f0\u7f51 \"quoted\"", "scopes": [repo, host]},
            {"ref": "DEPLOY_TOKEN", "description": "", "scopes": [host]},
        ],
        "defaults": [
            {"service": "Agora", "ref": "Agora:Astation dev"},
            {"service": "agora", "ref": "agora:playground", "project_id": OTHER_PROJECT_ID},
            {"service": "Fish Audio", "ref": "FISH_AUDIO_API_KEY", "project_id": PROJECT_ID},
        ],
    }
    text = sealed_json(names)
    valid = [
        {"json": sealed_json(c), "content": content_vector(c)}
        for c in (names, {"kind": "names", "entries": [], "defaults": []})
    ]

    def listed(entries, defaults=None):
        return json.dumps({"v": 1, "kind": "names", "entries": entries, "defaults": defaults or []},
                          ensure_ascii=False, separators=(",", ":"))

    def entry(ref="NAME", description="", scopes=None, **more):
        return dict({"ref": ref, "description": description, "scopes": scopes or [{"scope": "global"}]}, **more)

    two = [{"scope": "global"}, {"scope": "project", "id": PROJECT_ID}]
    agora_entry = entry("Agora:dev", scopes=two)
    invalid = [
        '{"v":1,"kind":"names","entries":{},"defaults":[]}',
        '{"v":1,"kind":"names","entries":[],"defaults":null}',
        listed(["NAME"]),
        listed([{"ref": "NAME", "scopes": [{"scope": "global"}]}]),
        listed([entry(note="x")]),
        listed([entry(description=7)]),
        listed([entry(service=7)]),
        listed([{"ref": "NAME", "description": "", "scopes": {"scope": "global"}}]),
        listed([entry("has space")]),
        listed([entry("atem.names")]),
        listed([entry("Agora:")]),
        listed([entry(scopes=[{"scope": "global"}] * 65)]),
        listed([entry(scopes=[{"scope": "global", "id": "x"}])]),
        listed([entry(scopes=[{"scope": "project"}])]),
        listed([entry(scopes=[{"scope": "project", "id": REPO_KEY}])]),
        listed([entry(scopes=[{"scope": "repo", "id": "github.com/Agora-Build/DialF"}])]),
        listed([entry(scopes=[{"scope": "host", "id": 7}])]),
        listed([entry(scopes=[{"scope": "global", "kid": "2a3b4c5d"}])]),
        listed([entry(scopes=["global"])]),
        listed([entry("Agora:dev", service="Agora")]),
        listed([entry(service="Fish Audio ")]),
        listed([entry(description="a\u0007b")]),
        listed([entry(description="a\u200bb")]),
        listed([entry(description="d" * 257)]),
        '{"v":1,"kind":"names","entries":[{"ref":"NAME","description":"","scopes":[]}],"defaults":[]}',
        listed([entry("Agora:dev", scopes=[{"scope": "global"}, {"scope": "global"}])]),
        listed([entry(scopes=two)]),
        listed([entry("NAME"), entry("name")]),
        listed([entry("Agora:dev", scopes=two), entry("agora:dev", scopes=[{"scope": "project", "id": PROJECT_ID}])]),
        listed([agora_entry], ["Agora"]),
        listed([agora_entry], [{"service": "Agora"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "scope": "global"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "project_id": 7}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:"}]),
        listed([agora_entry], [{"service": "Agora ", "ref": "Agora:dev"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "project_id": REPO_KEY}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:prod"}]),
        listed([agora_entry, entry("NAME", service="Fish Audio")], [{"service": "Agora", "ref": "NAME"}]),
        listed([agora_entry, entry("NAME")], [{"service": "Fish Audio", "ref": "NAME"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev"}, {"service": "AGORA", "ref": "agora:dev"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "project_id": PROJECT_ID}] * 2),
    ]
    invalid_cases = []
    for text_ in invalid:
        try:
            sealed_value(text_)
        except Refused as r:
            assert r.cls == "malformed"
            invalid_cases.append({"json": text_, "reason": r.reason})
        else:
            raise AssertionError(f"{text_[:200]!r} is a names list")
    assert len({c["reason"] for c in invalid_cases}) == 14

    # The counts' bounds, each list given by its rule and its JSON's hash
    # rather than in full: `entries` named N0000, N0001, … in the global
    # scope with an empty description; `defaults` for the service Agora and
    # the one entry Agora:dev (global), default i for the project
    # <i as 8 hex digits>-0000-4000-8000-000000000000.
    bounds = []
    for what, count in (("entries", 1024), ("entries", 1025), ("defaults", 256), ("defaults", 257)):
        if what == "entries":
            text_ = listed([entry(f"N{i:04d}") for i in range(count)])
        else:
            text_ = listed(
                [entry("Agora:dev")],
                [{"service": "Agora", "ref": "Agora:dev", "project_id": f"{i:08x}-0000-4000-8000-000000000000"}
                 for i in range(count)],
            )
        case = {"what": what, "count": count, "bytes": len(text_.encode("utf-8")),
                "sha256": sha256(text_.encode("utf-8")).hex()}
        try:
            assert sealed_json(sealed_value(text_)) == text_
        except Refused as r:
            case["reason"] = r.reason
        bounds.append(case)
    assert [("reason" in c) for c in bounds] == [False, True, False, True]

    alone = []
    for service, project_id in [
        ("Agora", None),
        ("Agora", PROJECT_ID),
        ("AGORA", OTHER_PROJECT_ID),
        ("Fish Audio", None),
        ("fish audio", PROJECT_ID),
        ("OpenRouter", PROJECT_ID),
        ("Anthropic", None),
        ("DEPLOY_TOKEN", None),
    ]:
        alone.append(dict({"service": service, "project_id": project_id}, **service_alone(names, service, project_id)))
    words = ["FISH_AUDIO_API_KEY", "deploy_token", "Agora", "OpenRouter", "Agora:Astation dev", "atem.names",
             "NOT_LISTED", "not a name"]
    return {
        "valid": valid,
        "invalid": invalid_cases,
        "bounds": bounds,
        "lookup": {
            "json": text,
            "service_alone": alone,
            "has_name": [{"word": w, "named_value": has_name(names, w)} for w in words],
        },
    }


def flip_s(signature):
    """The same signature with high S (n - s): valid ECDSA, refused by atem."""
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_N - s).to_bytes(32, "big")


def build_refusals(members, context, scopes, rows, by_scope, manifest_bytes, dir_entries, grant_bytes, device_pub):
    """Single statements a reader must refuse. Each is signed, so only the
    rule refuses it; its class and effect are derived by the reader above."""
    out, at_cap = [], []
    p_scope = scopes["repo"]
    p_kid = SCOPE_KEYS["repo"][1]
    entries = sorted(by_scope["repo"], key=lambda e: e[0])
    row = rows[2]
    rv = {
        "nh": bytes.fromhex(row["name_hmac"]),
        "ver": row["version"],
        "ct": bytes.fromhex(row["ct_hash"]),
        "nct": bytes.fromhex(row["name_ct_hash"]),
    }

    def case(name, kind, statement, signature, expect_class, extra_context=None, alg="p256"):
        ctx = dict(context, **(extra_context or {}))
        effect = expected_effect(members, kind, statement, signature, ctx)
        assert effect.get("class") == expect_class, (name, effect)
        item = {
            "name": name,
            "kind": kind,
            "statement": statement.hex(),
            "signature": signature.hex(),
            "signature_alg": alg,
        }
        if extra_context:
            item["context"] = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in extra_context.items()}
        item["expect"] = effect
        out.append(item)

    def row_fields(**over):
        f = {
            "label": "atem-cred-row-v1", "account": ACCOUNT, "signer": SIGNER, "scope": p_scope, "kid": p_kid,
            "nh": rv["nh"], "ver": u64(rv["ver"]), "ct": rv["ct"], "nct": rv["nct"],
        }
        f.update(over)
        return [f["label"], f["account"], f["signer"], f["scope"], f["kid"], f["nh"], f["ver"], f["ct"], f["nct"]]

    def manifest(fields_after, counter=MANIFEST_COUNTERS["repo"]):
        return enc(["atem-cred-manifest-v1", ACCOUNT, SIGNER, p_scope, p_kid, u64(counter)] + fields_after)

    def directory(entries_raw, counter=DIR_COUNTER, index_kid=INDEX_KID):
        return enc(["atem-scope-directory-v1", ACCOUNT, SIGNER, u64(counter), index_kid] + entries_raw)

    def grant(kind="scope", kid=p_kid, scope=p_scope, dir_counter=DIR_COUNTER, device_id=DEVICE_ID,
              dpub=None, signer=SIGNER, extra=None):
        sealed = grant_bytes[SCOPE_KEYS["repo"][1]][1]
        fields = ["atem-cred-grant-v1", ACCOUNT, signer, kind, device_id, dpub or device_pub, kid, scope,
                  u64(dir_counter), sealed]
        return enc(fields + (extra or []))

    def entries_of(es):
        return [manifest_entry(*e) for e in es]

    # malformed
    s = enc(row_fields(label="atem-cred-rows-v1"))
    case("wrong label", "row", s, sign(s), "malformed")
    s = enc(row_fields() + [b"extra"])
    case("row with an extra field", "row", s, sign(s), "malformed")
    s = grant(extra=[b"extra"])
    case("grant with an extra field", "grant", s, sign(s), "malformed")
    s = enc(row_fields(account=b"\xffacct-1"))
    case("account not UTF-8", "row", s, sign(s), "malformed")
    s = enc(row_fields(signer="mgr 1"))
    case("signer outside the id rule", "row", s, sign(s), "malformed")
    s = enc(row_fields(ver=(3).to_bytes(4, "big")))
    case("version of 4 bytes", "row", s, sign(s), "malformed")
    s = enc(row_fields()[:-1])
    case("row without the display name's hash", "row", s, sign(s), "malformed")
    s = manifest(entries_of(list(reversed(entries))))
    case("manifest entries out of order", "manifest", s, sign(s), "malformed")
    s = manifest(entries_of([entries[0], entries[0]]))
    case("manifest names one credential twice", "manifest", s, sign(s), "malformed")
    s = manifest([enc([entries[0][0], u64(entries[0][1]), entries[0][2], b"extra"])])
    case("manifest entry of four parts", "manifest", s, sign(s), "malformed")
    s = manifest([enc([entries[0][0], u64(0), entries[0][2]])])
    case("manifest entry at version 0", "manifest", s, sign(s), "malformed")
    s = manifest(entries_of(entries), counter=0)
    case("manifest counter 0", "manifest", s, sign(s), "malformed")
    many = sorted(
        (sha256(enc(["atem-test-entry", u64(i)])), 1, sha256(u64(i))) for i in range(MAX_ENTRIES + 1)
    )
    s = manifest(entries_of(many))
    case("manifest of 1,025 entries", "manifest", s, sign(s), "malformed")
    good = [directory_entry(*e) for e in sorted(dir_entries, key=lambda e: e[0])]
    p_pin = next(e for e in dir_entries if e[0] == p_scope)
    s = directory([directory_entry(*p_pin), directory_entry(*p_pin)])
    case("directory names one scope twice", "directory", s, sign(s), "malformed")
    s = directory([directory_entry(p_scope[:31], *p_pin[1:])])
    case("directory scope_hmac of 31 bytes", "directory", s, sign(s), "malformed")
    s = directory(good, index_kid="1D2E3F40")
    case("directory index kid in upper case", "directory", s, sign(s), "malformed")
    s = directory([enc([p_pin[0], u64(p_pin[1]), p_pin[2]])])
    case("directory entry of three parts", "directory", s, sign(s), "malformed")
    s = directory(good, counter=0)
    case("directory counter 0", "directory", s, sign(s), "malformed")
    s = grant(kind="index", kid=INDEX_KID, scope=p_scope)
    case("index grant naming a scope", "grant", s, sign(s), "malformed")
    s = grant(scope=b"")
    case("scope grant naming no scope", "grant", s, sign(s), "malformed")
    s = grant(kind="K", kid="0123abcd", scope=b"")
    case("credential grant of type K", "grant", s, sign(s), "malformed")
    s = grant(dir_counter=0)
    case("grant with dir_counter 0", "grant", s, sign(s), "malformed")
    over = COUNTER_MAX + 1
    s = directory(good, counter=over)
    case("directory counter above 2^62", "directory", s, sign(s), "malformed")
    s = manifest(entries_of(entries), counter=over)
    case("manifest counter above 2^62", "manifest", s, sign(s), "malformed")
    s = directory([directory_entry(p_pin[0], over, p_pin[2], p_pin[3])])
    case("directory pin of a manifest counter above 2^62", "directory", s, sign(s), "malformed")
    s = grant(dir_counter=over)
    case("grant with dir_counter above 2^62", "grant", s, sign(s), "malformed")
    for name, kind, s in [
        ("a directory at exactly 2^62: accepted", "directory", directory(good, counter=COUNTER_MAX)),
        ("a manifest at exactly 2^62: accepted", "manifest", manifest(entries_of(entries), counter=COUNTER_MAX)),
        ("a grant with dir_counter exactly 2^62: accepted", "grant", grant(dir_counter=COUNTER_MAX)),
    ]:
        effect = expected_effect(members, kind, s, sign(s), context)
        assert effect == {"accepted": True}, (name, effect)
        at_cap.append({"name": name, "kind": kind, "statement": s.hex(), "signature": sign(s).hex(),
                       "expect": effect})

    # signatures
    s = bytes.fromhex(row["statement"])
    good_sig = bytes.fromhex(row["signature"])
    case("row signature with high S", "row", s, flip_s(good_sig), "bad_signature")
    case("row signed by another key", "row", s, p256_sign(b"\x56" * 32, s), "bad_signature")
    case("row signature of 63 bytes", "row", s, good_sig[:63], "bad_signature")

    # signer classes (the host's committed device list, inputs.device_list)
    for signer, cls, alg in [
        ("mgr-ed", "signer_not_p256", "ed25519"),
        ("viewer-1", "signer_not_manager", "p256"),
        ("mgr-old", "signer_not_manager", "p256"),
        ("svc-1", "signer_not_manager", "p256"),
    ]:
        s = enc(row_fields(signer=signer))
        case(f"row signed by {signer}", "row", s, sign_as(signer, s), cls, alg=alg)
    s = enc(row_fields(signer=ABSENT[0]))
    case(f"row signed by {ABSENT[0]}, absent from the committed list", "row", s, p256_sign(ABSENT[1], s),
         "signer_unknown")
    s = grant(signer="mgr-old")
    case("grant signed by mgr-old", "grant", s, sign_as("mgr-old", s), "signer_not_manager")

    # several faults at once: the first check in the order decides
    # (parse, signer class, signature, then account or device)
    s = enc(row_fields(signer=ABSENT[0])[:-1])
    case("a row of eight fields by an absent signer (parse first: exit 6)", "row", s, p256_sign(ABSENT[1], s),
         "malformed")
    s = enc(row_fields(signer=ABSENT[0]))
    case("an absent signer with a bad signature (signer class first: exit 1)", "row", s, p256_sign(b"\x56" * 32, s),
         "signer_unknown")
    s = enc(row_fields(signer=ABSENT[0], account="acct-2"))
    case("an absent signer for another account (signer class first: exit 1)", "row", s, p256_sign(ABSENT[1], s),
         "signer_unknown")
    s = enc(row_fields(account="acct-2"))
    case("another account with a bad signature (signature first)", "row", s, flip_s(sign(s)), "bad_signature")

    # context
    s = enc(row_fields(account="acct-2"))
    case("row for another account", "row", s, sign(s), "mismatch")
    s = grant(device_id="dev-2")
    case("grant for another device_id", "grant", s, sign(s), "mismatch")
    s = grant(dpub=x25519_public(b"\x21" * 32))
    case("grant for another device_pub", "grant", s, sign(s), "mismatch")
    decoded = base64.b64decode(row["value_c1"].split(".", 2)[2])
    s = enc(row_fields(ct=sha256(decoded)))
    case("row ct_hash over the decoded bytes, not the c1. text", "row", s, sign(s), "mismatch",
         {"value_c1": row["value_c1"]})
    s = enc(row_fields(kid=SCOPE_KEYS["global"][1]))
    case("row kid differs from its value's c1. kid", "row", s, sign(s), "mismatch",
         {"value_c1": row["value_c1"]})
    return out, at_cap


def build_reads(members, context, scopes, rows, by_scope, manifest_bytes, pins, directory, grants):
    """Whole reads of the repo's ANTHROPIC_API_KEY: this read's grants
    (indexes into `grants`), the floor, the directory (and, once, the
    directory fetched again), the repo's manifest and the row; each case
    breaks one rule or shows one path. The outcome is derived by
    `read_model`."""
    row = rows[2]
    p_scope = scopes["repo"]
    p_kid = SCOPE_KEYS["repo"][1]
    entries = by_scope["repo"]
    valid_grants = [0, 1, 2]
    with_next_kid = [0, 1, 2, 3]

    def signed(statement):
        return {"statement": statement.hex(), "signature": p256_sign(SIGNER_SECRET, statement).hex()}

    base = {
        "scope_hmac": p_scope.hex(),
        "name_hmac": row["name_hmac"],
        "floor": {"counter": 0, "hash": None},
        "grant_refs": valid_grants,
        "directory": signed(directory),
        "manifest": signed(manifest_bytes["repo"]),
        "row": {"statement": row["statement"], "signature": row["signature"]},
        "value_c1": row["value_c1"],
        "name_c1": row["name_c1"],
    }
    h7 = sha256(directory).hex()
    other_dir = directory_statement(ACCOUNT, SIGNER, DIR_COUNTER, INDEX_KID, pins(repo_counter=4))
    m4 = manifest_statement(ACCOUNT, SIGNER, p_scope, p_kid, 4, entries)
    m6 = manifest_statement(ACCOUNT, SIGNER, p_scope, p_kid, 6, entries)
    d8 = directory_statement(ACCOUNT, SIGNER, DIR_COUNTER + 1, INDEX_KID,
                             pins(repo_counter=6, repo_bytes=m6))
    m_fewer = manifest_statement(ACCOUNT, SIGNER, p_scope, p_kid, 5, entries[:1])
    d_kid = directory_statement(ACCOUNT, SIGNER, DIR_COUNTER, INDEX_KID, pins(repo_kid=NEXT_REPO_KEY[1]))
    other_scope = scope_hmac(INDEX_KEY, "repo", "github.com/agora-build/other")
    m_other = manifest_statement(ACCOUNT, SIGNER, other_scope, p_kid, 5, entries)
    key, kid = SCOPE_KEYS["repo"]
    nh = bytes.fromhex(row["name_hmac"])
    old_v = c1(kid, key, b"\xc0" * 24, sealed_json(named_value("sk-ant-test-dialf-old")).encode(),
               value_aad(ACCOUNT, p_scope, kid, nh, 2))
    old_n = c1(kid, key, b"\xc1" * 24, b"ANTHROPIC_API_KEY", name_aad(ACCOUNT, p_scope, kid, nh, 2))
    old = row_statement(ACCOUNT, SIGNER, p_scope, kid, nh, 2, ct_hash(old_v), ct_hash(old_n))
    wrong_scope_row = row_statement(ACCOUNT, SIGNER, scopes["global"], kid, nh, row["version"],
                                    bytes.fromhex(row["ct_hash"]), bytes.fromhex(row["name_ct_hash"]))
    cases = [
        ("a fresh host's first read: every dir_counter equals the directory's counter", {}, 0),
        ("a directory at the floor with the hash recorded: identical bytes",
         {"floor": {"counter": DIR_COUNTER, "hash": h7}}, 0),
        ("a manifest above the pin: the directory fetched again pins it",
         {"manifest": signed(m6), "refetch": signed(d8)}, 0),
        ("a directory pinning a kid this read holds no grant for", {"directory": signed(d_kid)}, 3),
        ("a directory below the floor", {"floor": {"counter": DIR_COUNTER + 1, "hash": None}}, 6),
        ("another directory at the floor", {"floor": {"counter": DIR_COUNTER, "hash": sha256(other_dir).hex()}}, 6),
        ("a manifest counter below the pin", {"manifest": signed(m4)}, 6),
        ("a manifest above the pin, and the directory fetched again still pins the lower one",
         {"manifest": signed(m6), "refetch": signed(directory)}, 6),
        ("a manifest hash other than the directory's pin (two manifests at one counter)",
         {"manifest": signed(m_fewer)}, 6),
        ("a manifest kid other than the directory's pin (the read granted at the pinned kid)",
         {"directory": signed(d_kid), "grant_refs": with_next_kid}, 6),
        ("a manifest whose scope isn't in the directory", {"manifest": signed(m_other)}, 6),
        ("a row older than its manifest entry", {"row": signed(old), "value_c1": old_v, "name_c1": old_n}, 6),
        ("a row whose scope_hmac isn't its manifest's", {"row": signed(wrong_scope_row)}, 6),
    ]
    out = []
    for name, over, want in cases:
        c = dict(base, **over)
        model = dict(c)
        model["scope_hmac"] = bytes.fromhex(c["scope_hmac"])
        model["name_hmac"] = bytes.fromhex(c["name_hmac"])
        model["floor"] = {
            "counter": c["floor"]["counter"],
            "hash": bytes.fromhex(c["floor"]["hash"]) if c["floor"]["hash"] else None,
        }
        model["grants"] = [
            {"statement": bytes.fromhex(grants[i]["statement"]), "signature": bytes.fromhex(grants[i]["signature"])}
            for i in c["grant_refs"]
        ]
        for part in ("directory", "refetch", "manifest", "row"):
            if part in c:
                model[part] = {k: bytes.fromhex(v) for k, v in c[part].items()}
        expect = read_model(members, context, model)
        assert expect["exit"] == want, (name, expect)
        out.append(dict({"case": name}, **c, expect=expect))
    return out


def build_floor(scopes, pins, directory):
    """A host's floor through grants and directories, step by step."""
    d7 = directory
    d7b = directory_statement(ACCOUNT, SIGNER, 7, INDEX_KID, pins(repo_counter=4))
    d8 = directory_statement(ACCOUNT, SIGNER, 8, INDEX_KID, pins())
    d9 = directory_statement(ACCOUNT, SIGNER, 9, INDEX_KID, pins())
    steps_in = [
        ("grant", 7), ("directory", 7, d7), ("directory", 7, d7b), ("directory", 7, d7),
        ("grant", 7), ("grant", 9), ("directory", 8, d8), ("directory", 9, d9), ("directory", 7, d7),
    ]
    floor = (0, None)
    steps = []
    for step in steps_in:
        if step[0] == "grant":
            floor = floor_grant(floor, step[1])
            item = {"grant_dir_counter": step[1]}
        else:
            digest = sha256(step[2])
            floor, why = floor_directory(floor, step[1], digest)
            item = {"directory_counter": step[1], "directory_hash": digest.hex(),
                    "accepted": why is None}
            if why:
                item["refused"] = why
        item["floor_after"] = {"counter": floor[0], "hash": floor[1].hex() if floor[1] else None}
        steps.append(item)
    return {"start": {"counter": 0, "hash": None}, "steps": steps}


def scenario(title, repo, repo_scope, global_scope, **extra):
    return {
        "case": title,
        "repo": repo,
        "scopes": {"repo": repo_scope, "global": global_scope},
        **extra,
    }


def S(in_directory=True, grant="current", entries=None, manifest_served=True, rows_served=True):
    out = {"in_directory": in_directory, "grant": grant if in_directory else "none",
           "entries": dict(entries or {})}
    if not manifest_served:
        out["manifest_served"] = False
    if not rows_served:
        out["rows_served"] = False
    return out


KEY_P = {"ANTHROPIC_API_KEY": "sk-ant-test-dialf"}
KEY_G = {"ANTHROPIC_API_KEY": "sk-ant-test-global"}
URL = "https://gateway.example.com/anthropic"


def build_resolve_cases():
    P = REPO_KEY
    none = S(in_directory=False)
    cases = [
        scenario("repo key and base URL", P, S(entries={**KEY_P, "ANTHROPIC_BASE_URL": URL}), S(entries=KEY_G)),
        scenario("a repo base URL without a key: no_key, never the global key", P,
                 S(entries={"ANTHROPIC_BASE_URL": URL}), S(entries=KEY_G)),
        scenario("global auth token with its own base URL", P, S(entries={"OPENAI_API_KEY": "sk-o"}),
                 S(entries={"ANTHROPIC_AUTH_TOKEN": "tok-global", "ANTHROPIC_BASE_URL": URL})),
        scenario("repo scope not granted: no fallback", P, S(grant="none", entries=KEY_P), S(entries=KEY_G)),
        scenario("repo scope granted at an old kid only", P, S(grant="old", entries=KEY_P), S(entries=KEY_G)),
        scenario("repo manifest not served", P, S(entries=KEY_P, manifest_served=False), S(entries=KEY_G)),
        scenario("repo row not served", P, S(entries=KEY_P, rows_served=False), S(entries=KEY_G)),
        scenario("repo has no scope: global", P, none, S(entries=KEY_G)),
        scenario("a local: key has no repo scope", "local:scratch", S(entries=KEY_P),
                 S(entries={"ANTHROPIC_AUTH_TOKEN": "tok-global"})),
        scenario("no repo at all", None, S(entries=KEY_P), S(entries=KEY_G)),
        scenario("auth token in the repo scope", P, S(entries={"ANTHROPIC_AUTH_TOKEN": "tok-dialf"}),
                 S(entries=KEY_G)),
        scenario("both kinds in one scope", P,
                 S(entries={**KEY_P, "ANTHROPIC_AUTH_TOKEN": "tok-dialf"}), S(entries=KEY_G)),
        scenario("a key with a space", P, S(entries={"ANTHROPIC_API_KEY": "sk-ant test"}), S(entries=KEY_G)),
        scenario("a key outside visible ASCII", P, S(entries={"ANTHROPIC_API_KEY": "sk-ant-tëst"}),
                 S(entries=KEY_G)),
        scenario("a key of 4,097 bytes", P, S(entries={"ANTHROPIC_API_KEY": "k" * 4097}), S(entries=KEY_G)),
        scenario("a base URL over http", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "http://127.0.0.1:8080"}), S(entries=KEY_G)),
        scenario("a base URL with user info", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://u:p@gateway.example.com"}), S(entries=KEY_G)),
        scenario("a base URL with a query", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://gateway.example.com/v1?x=1"}),
                 S(entries=KEY_G)),
        scenario("a base URL with a fragment", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://gateway.example.com/#f"}), S(entries=KEY_G)),
        scenario("a base URL that isn't absolute", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "gateway.example.com"}), S(entries=KEY_G)),
        scenario("a base URL with an unclosed IPv6 bracket", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://[::1/x"}), S(entries=KEY_G)),
        scenario("a base URL with a bracketed IPv6 literal", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://[::1]/x"}), S(entries=KEY_G)),
        scenario("a base URL with an IPv4 literal", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://10.0.0.1/v1"}), S(entries=KEY_G)),
        scenario("a base URL whose host is a hyphen", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://-/"}), S(entries=KEY_G)),
        scenario("a base URL with an empty label", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://a..b"}), S(entries=KEY_G)),
        scenario("a base URL with a trailing dot", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://gateway.example.com./v1"}), S(entries=KEY_G)),
        scenario("a base URL with a hex IPv4 host (WHATWG reads 0x7f000001 as 127.0.0.1)", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://0x7f000001"}), S(entries=KEY_G)),
        scenario("a base URL with dotted hex IPv4 labels", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://0x7f.0x0.0x0.0x1"}), S(entries=KEY_G)),
        scenario("a base URL whose host is 0x (WHATWG reads it as 0.0.0.0)", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://0x"}), S(entries=KEY_G)),
        scenario("a base URL with an octal IPv4 label", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://0177.0.0.1"}), S(entries=KEY_G)),
        scenario("a base URL with a port with a leading zero", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://gateway.example.com:08443/v1"}),
                 S(entries=KEY_G)),
        scenario("a base URL with port 0", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://gateway.example.com:0/"}), S(entries=KEY_G)),
        scenario("a base URL with an all-digit middle label (a WHATWG domain)", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://api.123.example.com/v1"}), S(entries=KEY_G)),
        scenario("a base URL with a port and a path", P,
                 S(entries={**KEY_P, "ANTHROPIC_BASE_URL": "https://gateway.example.com:8443/v1"}),
                 S(entries=KEY_G)),
        scenario("no key anywhere", P, S(entries={"OPENAI_API_KEY": "sk-o"}), S(entries={"OPENAI_API_KEY": "sk-o"})),
        scenario("global scope not granted", P, none, S(grant="none", entries=KEY_G)),
        scenario("no scope at all", P, none, S(in_directory=False)),
        scenario("no index grant", P, S(entries=KEY_P), S(entries=KEY_G), index_grant=False),
        scenario("names match case-insensitively", P, S(entries={"anthropic_api_key": "sk-ant-test-dialf"}), S()),
    ]
    for c in cases:
        c["expect"] = resolve_anthropic(c)
    return cases


OKEY_P = {"OPENAI_API_KEY": "sk-openai-test-dialf"}
OKEY_G = {"OPENAI_API_KEY": "sk-openai-test-global"}
OURL = "https://gateway.example.com/openai/v1"


def build_openai_cases():
    P = REPO_KEY
    none = S(in_directory=False)
    cases = [
        scenario("repo key and base URL", P, S(entries={**OKEY_P, "OPENAI_BASE_URL": OURL}), S(entries=OKEY_G)),
        scenario("a repo base URL without a key: no_key, never the global key", P,
                 S(entries={"OPENAI_BASE_URL": OURL}), S(entries=OKEY_G)),
        scenario("an Anthropic key alone is passed over: the global OpenAI key", P, S(entries=KEY_P),
                 S(entries=OKEY_G)),
        scenario("global key with its own base URL", P, none,
                 S(entries={**OKEY_G, "OPENAI_BASE_URL": OURL})),
        scenario("an Anthropic and an OpenAI key in one scope", P, S(entries={**KEY_P, **OKEY_P}),
                 S(entries=OKEY_G)),
        scenario("repo scope not granted: no fallback", P, S(grant="none", entries=OKEY_P), S(entries=OKEY_G)),
        scenario("repo manifest not served", P, S(entries=OKEY_P, manifest_served=False), S(entries=OKEY_G)),
        scenario("repo row not served", P, S(entries=OKEY_P, rows_served=False), S(entries=OKEY_G)),
        scenario("a local: key has no repo scope", "local:scratch", S(entries=OKEY_P), S(entries=OKEY_G)),
        scenario("a key with a space", P, S(entries={"OPENAI_API_KEY": "sk-openai test"}), S(entries=OKEY_G)),
        scenario("a key of 4,097 bytes", P, S(entries={"OPENAI_API_KEY": "k" * 4097}), S(entries=OKEY_G)),
        scenario("a base URL over http", P,
                 S(entries={**OKEY_P, "OPENAI_BASE_URL": "http://127.0.0.1:8080"}), S(entries=OKEY_G)),
        scenario("a base URL with an IPv4 literal", P,
                 S(entries={**OKEY_P, "OPENAI_BASE_URL": "https://10.0.0.1/v1"}), S(entries=OKEY_G)),
        scenario("a base URL with user info", P,
                 S(entries={**OKEY_P, "OPENAI_BASE_URL": "https://u:p@gateway.example.com"}), S(entries=OKEY_G)),
        scenario("Anthropic keys only: no_key", P, S(entries=KEY_P), S(entries=KEY_G)),
        scenario("no index grant", P, S(entries=OKEY_P), S(entries=OKEY_G), index_grant=False),
        scenario("names match case-insensitively", P,
                 S(entries={"openai_api_key": "sk-openai-test-dialf", "OpenAI_Base_URL": OURL}), S()),
    ]
    for c in cases:
        c["expect"] = resolve_openai(c)
    return cases


def build_get_cases():
    P = REPO_KEY
    none = S(in_directory=False)
    o = {"OPENAI_API_KEY": "sk-o"}
    cases = [
        scenario("found in the repo scope", P, S(entries=o), S(entries=o), name="OPENAI_API_KEY"),
        scenario("not in the repo's manifest: global", P, S(entries={"OTHER": "x"}), S(entries=o),
                 name="openai_api_key"),
        scenario("repo scope not granted: exit 3, no fallback", P, S(grant="none"), S(entries=o),
                 name="OPENAI_API_KEY"),
        scenario("repo scope granted at an old kid only: exit 3", P, S(grant="old", entries=o), S(entries=o),
                 name="OPENAI_API_KEY"),
        scenario("repo manifest not served: exit 1, no fallback", P, S(entries=o, manifest_served=False),
                 S(entries=o), name="OPENAI_API_KEY"),
        scenario("listed name whose row isn't served: exit 1, no fallback", P, S(entries=o, rows_served=False),
                 S(entries=o), name="OPENAI_API_KEY"),
        scenario("repo has no scope: global", P, none, S(entries=o), name="OPENAI_API_KEY"),
        scenario("found nowhere", P, S(entries={"OTHER": "x"}), S(entries={"OTHER": "x"}), name="OPENAI_API_KEY"),
        scenario("a local: key reads global only", "local:scratch", S(entries=o), S(), name="OPENAI_API_KEY"),
        scenario("global exists but isn't granted", P, S(entries={"OTHER": "x"}), S(grant="none", entries=o),
                 name="OPENAI_API_KEY"),
        scenario("no index grant", P, S(entries=o), S(entries=o), name="OPENAI_API_KEY", index_grant=False),
    ]
    for c in cases:
        c["expect"] = cred_get(c)
    return cases


def main(argv):
    check = "--check" in argv
    paths = [a for a in argv if a != "--check"]
    if len(paths) != 1:
        print(__doc__.strip().split("\n\n")[-2], file=sys.stderr)
        return 2
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if check:
        with open(paths[0], encoding="utf-8") as f:
            if f.read() != text:
                print(f"{paths[0]}: differs from what this script generates", file=sys.stderr)
                return 1
        print(f"{paths[0]}: ok (and the primitives reproduce the Rust known answers)")
        return 0
    with open(paths[0], "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {paths[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
