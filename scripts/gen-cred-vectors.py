#!/usr/bin/env python3
"""Generates, or checks, the account Credentials vectors (build step 5).

The formats are designs/e2e-encryption.md "Credentials formats (build step
5)" and designs/credentials.md (the four scopes, the references, a row's
sealed value, the list of names, the agent tools, an MCP server, which
commit needs no confirmation, who holds which key). This script writes them
down a second time, from that text, with Python's standard library and the
`cryptography` package only (as scripts/check-r9-vectors.py), and no code of
this repository:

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
`resolve_openai`, `cred_get`); a model of the commit builder gives each
commit of `commits` (the confirmation it asks, its rows, manifests,
directory and keys to grant, byte for byte with the case's nonces, or why
it is refused); and a model of the device list's groups gives `holders`
(which host is called for which key, and what a change to the list calls
for). `remote_label` and `repo_key_of_remote` are written again from
`atem_client::repo`.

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
import unicodedata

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


# Unicode's White_Space, the data `atem_client::repo` reads a remote by.
WHITE_SPACE = "\t\n\x0b\x0c\r \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) + "\u2028\u2029\u202f\u205f\u3000"


def remote_label(url):
    """`atem_client::repo::remote_label`, written again from its doc."""
    u = url.strip(WHITE_SPACE)
    if "://" in u:
        rest = u[u.index("://") + 3 :]
        authority, _, path = rest.partition("/")
        host = authority.rsplit("@", 1)[-1]
        host = re.sub(r"(:[0-9]+)+$", "", host, flags=re.ASCII)
    elif ":" in u:
        left, path = u.split(":", 1)
        if "/" in left:
            return None
        host = left.rsplit("@", 1)[-1]
    else:
        return None
    before = None
    while path != before:
        before = path
        path = path.strip("/")
        path = path[:-4] if ascii_lower(path).endswith(".git") else path
    if not host or not path:
        return None
    label = f"{host}/{path}"
    hidden = any(c in WHITE_SPACE or unicodedata.category(c) in ("Cc", "Cf") for c in label)
    # A repo key holds none of `@`, `:`, `?`, `#` (groups.md section 3):
    # a remote that would give one has no key.
    excluded = any(c in "@:?#" for c in label)
    return None if hidden or excluded or ascii_lower(label[:6]) == "local:" else label


def repo_key_of_remote(url):
    label = remote_label(url)
    return ascii_lower(label) if label is not None else None


def repo_key_ok(key):
    """`atem_client::repo::is_repo_key`: exactly what the normalizer makes
    of some remote."""
    return repo_key_of_remote("https://" + key) == key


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
    if kind == "group":
        return UUID4_RE.fullmatch(ident) is not None
    if kind == "repo":
        return repo_key_ok(ident)
    return False


def scope_input(kind, ident=None):
    """`enc("global")`, `enc("host", host_id)`, `enc("group", group_id)`
    or `enc("repo", repo_key)`."""
    assert scope_ok(kind, ident), (kind, ident)
    return enc([kind]) if ident is None else enc([kind, ident])


def scope_hmac(index_key, kind, ident=None):
    return hmac256(i_scope(index_key), scope_input(kind, ident))


SERVICE_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,30}[A-Za-z0-9])?")
NAMES_LIST = "atem.names"
TOOLS_LIST = "atem.tools"
MCP_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 _-]{0,30}[A-Za-z0-9])?")


def is_mcp(ref):
    """Whether a connection is an MCP server's."""
    return ascii_lower(ref.split(":", 1)[0]) == "mcp" if ":" in ref else False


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
    connection (the first one ends the service), `atem.names` and
    `atem.tools` in any ASCII case are the two lists, anything else a named
    value. An MCP server's name has its own rule too ("MCP servers").
    Returns its kind, or raises `Refused("malformed", reason)`."""
    if ":" in text:
        service, name = text.split(":", 1)
        if SERVICE_RE.fullmatch(service) is None:
            raise Refused("malformed", "a connection's service is outside the service rule")
        if not connection_name_ok(name):
            raise Refused("malformed", "a connection's name is outside the display-name rule")
        if is_mcp(text) and MCP_NAME_RE.fullmatch(name) is None:
            raise Refused("malformed", MCP_REASONS["name"])
        return "connection"
    if ascii_lower(text) == NAMES_LIST:
        return "names"
    if ascii_lower(text) == TOOLS_LIST:
        return "tools"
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


def url_ok(value, scheme, host_ok):
    if not (1 <= len(value) <= 2048) or not all(0x21 <= ord(c) <= 0x7E for c in value):
        return False
    if not value.startswith(scheme) or "?" in value or "#" in value:
        return False
    authority = value[len(scheme) :].split("/", 1)[0]
    host, sep, port = authority.partition(":")
    if not host_ok(host):
        return False
    if sep and not (re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535):
        return False
    return True


def base_url_ok(value):
    """`https://`, a DNS name, an optional `:port` (1-65535, no leading
    zero), an optional path; visible ASCII only, no `?` or `#`, at most
    2,048 bytes."""
    return url_ok(value, "https://", dns_name_ok)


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
    """`atem cred get <name>` (no --group/--global): exit code and scope,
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
        count = "a names-list entry's scopes are 0 to 64, each once"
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
        if kind in ("names", "tools"):
            refuse(ref_reason)
        if "service" in e and (kind != "value" or SERVICE_RE.fullmatch(e["service"]) is None):
            refuse("a names-list entry's service is on a named value only, by the service rule")
        if not description_ok(e["description"]):
            refuse("a description is 0 to 256 bytes with no control or format character")
        if len(scopes) > 64 or len(set(scopes)) != len(scopes):
            refuse(count)
        if kind == "value" and len(scopes) != 1:
            refuse("a named value is in one scope")
        if is_mcp(e["ref"]) and not scopes:
            refuse("an MCP server is in at least one scope")
        entry = {"ref": e["ref"]}
        if "service" in e:
            entry["service"] = e["service"]
        entry["description"] = e["description"]
        entry["scopes"] = scopes
        out_entries.append(entry)
    out_defaults = []
    for d in defaults:
        shape = "a default has service, ref and, for one group, group_id"
        if not members(d, {"service", "ref"}, {"group_id"}):
            refuse(shape)
        if not (isinstance(d["service"], str) and isinstance(d["ref"], str) and isinstance(d.get("group_id", ""), str)):
            refuse(shape)
        try:
            reference(d["ref"])
        except Refused:
            refuse("a default's ref is an entry's of its service")
        if SERVICE_RE.fullmatch(d["service"]) is None:
            refuse("a default's service is outside the service rule")
        if "group_id" in d and UUID4_RE.fullmatch(d["group_id"]) is None:
            refuse("a default's group_id is a lowercase UUID v4")
        out_defaults.append(dict(d))
    places = [(ascii_lower(e["ref"]), sc) for e in out_entries for sc in e["scopes"]]
    if len(set(places)) != len(places):
        refuse("two names-list entries with the same ref share a scope")
    refs = [ascii_lower(e["ref"]) for e in out_entries]
    if any(not e["scopes"] and refs.count(ascii_lower(e["ref"])) > 1 for e in out_entries):
        refuse("a names-list entry with no scope is its ref's only entry")
    servers = {ascii_lower(e["ref"]) for e in out_entries if is_mcp(e["ref"])}
    if len({mcp_agent_name(ref.split(":", 1)[1]) for ref in servers}) != len(servers):
        refuse("two MCP servers have the same name for agents")
    for d in out_defaults:
        if not any(
            ascii_lower(e["ref"]) == ascii_lower(d["ref"])
            and entry_service(e) is not None
            and ascii_lower(entry_service(e)) == ascii_lower(d["service"])
            for e in out_entries
        ):
            refuse("a default's ref is an entry's of its service")
    targets = [(ascii_lower(d["service"]), d.get("group_id")) for d in out_defaults]
    if len(set(targets)) != len(targets):
        refuse("two defaults are for the same service and group")
    return {"entries": out_entries, "defaults": out_defaults}


def service_alone(names, service, group_id):
    """credentials.md "Lookup": the list's part of what a service alone
    means. Order 3 (the default for this group), order 5 (the default
    everywhere), and the service's credentials, each reference once: with no
    default, exactly one means that one."""

    def default(group):
        for d in names["defaults"]:
            if ascii_lower(d["service"]) == ascii_lower(service) and d.get("group_id") == group:
                return d["ref"]
        return None

    credentials = []
    for e in names["entries"]:
        own = entry_service(e)
        if own is not None and ascii_lower(own) == ascii_lower(service):
            if not any(ascii_lower(c) == ascii_lower(e["ref"]) for c in credentials):
                credentials.append(e["ref"])
    return {
        "group_default": default(group_id) if group_id is not None else None,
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


# The agent tools (credentials.md "Agent tools"). The built-in entries:
# id, kind, name, command, text, on.
BUILT_IN = [
    ("files", "tool", "Show files", None,
     "To show the user a file, page or picture, serve only the folder it needs with atem serv files, and give every "
     "address it prints. Give the links only to the user and to agents the user names.", True),
    ("memory", "tool", "Memory and vaults", None, None, True),
    ("dialf", "tool", "Phone control", "dialf",
     "To see or control a connected phone, use dialf. Start with dialf --help. Ask the user before a call or a text.",
     False),
    ("audictl", "tool", "Audio devices", "audictl",
     "To list or change this host's audio devices, volume or sample rate, use audictl. Start with audictl --help.",
     False),
    ("review", "rule", "Review on a web page", None,
     "For work that needs a review, make an HTML page with its text in the page itself and show it with atem serv "
     "files. Send the agents the user names the command that atem serv files prints for agents, with atem message "
     "send. Put their comments on the page. When all of them agree, update the page and tell the user. Building it "
     "still needs the user's yes.", True),
]
BUILT_IN_BY_ID = {b[0]: b for b in BUILT_IN}
MAX_TEXTS = 8192
MEMORY_BYTES = 600
TOOLS_REASONS = {
    "count": "the agent tools are 0 to 32 tools and 0 to 32 rules",
    "id": "an agent tool's id is 1 to 32 of [a-z0-9-]",
    "unknown_id": "an agent tool's id is a built-in one of its kind or begins with my-",
    "id_twice": "an agent tool's id is there once",
    "member": "a built-in agent tool has no name and no command, a rule no command and memory no text",
    "name": "an agent tool's name is outside the display-name rule",
    "command": "an agent tool's command is 1 to 64 of [A-Za-z0-9._+-]",
    "text": "an agent tool's text is one line of 1 to 300 characters, a rule's 1 to 1,000, in NFC, with no control "
            "or format character and no atem:memory:",
    "scopes": "an agent tool's scopes are 1 to 64, each once",
    "total": "the texts of the agent tools that are on are at most 8,192 bytes together",
    "size": "a sealed value is at most 65,536 bytes",
}


class ToolsRefused(Refused):
    """Which rule of the table a row breaks, and which entry."""

    def __init__(self, code, kind=None, index=None):
        super().__init__("malformed", TOOLS_REASONS[code])
        self.code, self.kind, self.index = code, kind, index


def tools_text_ok(text, kind):
    import unicodedata

    return (
        1 <= len(text) <= {"tool": 300, "rule": 1000}[kind]
        and unicodedata.normalize("NFC", text) == text
        and not any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in text)
        and "atem:memory:" not in text
    )


def tools_entry_fault(kind, e):
    """The first rule of the table an entry breaks on its own, or None."""
    if re.fullmatch(r"[a-z0-9-]{1,32}", e["id"]) is None:
        return "id"
    if e["id"].startswith("my-"):
        if kind == "rule" and "command" in e:
            return "member"
        if not connection_name_ok(e.get("name")):
            return "name"
        if kind == "tool" and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", e.get("command", "")) is None:
            return "command"
        if "text" not in e:
            return "text"
    else:
        if e["id"] not in BUILT_IN_BY_ID or BUILT_IN_BY_ID[e["id"]][1] != kind:
            return "unknown_id"
        if "name" in e or "command" in e or (e["id"] == "memory" and "text" in e):
            return "member"
    if "text" in e and not tools_text_ok(e["text"], kind):
        return "text"
    if not 1 <= len(e["scopes"]) <= 64 or len(set(e["scopes"])) != len(e["scopes"]):
        return "scopes"
    return None


def agent_tools(tools, rules):
    """credentials.md "Agent tools": the row's `tools` and `rules` read by
    the table, in the order the core applies its rules. Returns
    `{"tools", "rules"}`."""

    def refuse(reason):
        raise Refused("malformed", reason)

    if not (isinstance(tools, list) and isinstance(rules, list)):
        refuse("the agent tools' tools and rules are arrays")
    lists = {"tool": tools, "rule": rules}
    for kind, entries in lists.items():
        if len(entries) > 32:
            raise ToolsRefused("count", kind)
    read = {}
    for kind, entries in lists.items():
        read[kind] = []
        for e in entries:
            shape = "an agent tool has id, on, scopes and, where it may, name, command and text"
            words = ("id", "name", "command", "text")
            if not (isinstance(e, dict) and {"id", "on", "scopes"} <= set(e) <= {"on", "scopes", *words}):
                refuse(shape)
            if not (isinstance(e["on"], bool) and isinstance(e["scopes"], list)
                    and all(isinstance(e[w], str) for w in words if w in e)):
                refuse(shape)
            for sc in e["scopes"]:
                if not (
                    isinstance(sc, dict) and {"scope"} <= set(sc) <= {"scope", "id"}
                    and all(isinstance(x, str) for x in sc.values())
                    and scope_ok(sc["scope"], sc.get("id"))
                ):
                    refuse("an agent tool's scope isn't a scope")
            read[kind].append(dict(e, scopes=[(sc["scope"], sc.get("id")) for sc in e["scopes"]]))
    ids = set()
    for kind, entries in read.items():
        for i, e in enumerate(entries):
            fault = tools_entry_fault(kind, e) or ("id_twice" if e["id"] in ids else None)
            if fault:
                raise ToolsRefused(fault, kind, i)
            ids.add(e["id"])
    return {"tools": read["tool"], "rules": read["rule"]}


def tools_effective(row):
    """Every entry in the order agents see: the rules, then the tools, the
    built-in ones the row doesn't hold before its own."""
    shown = []
    for kind, entries in (("rule", row["rules"]), ("tool", row["tools"])):
        held = {e["id"] for e in entries}
        for ident, k, name, command, text, on in BUILT_IN:
            if k == kind and ident not in held:
                shown.append({"id": ident, "kind": kind, "built_in": True, "text_changed": False, "on": on,
                              "scopes": [("global", None)], "name": name, "command": command, "text": text})
        for e in entries:
            b = BUILT_IN_BY_ID.get(e["id"])
            shown.append({
                "id": e["id"], "kind": kind, "built_in": b is not None,
                "text_changed": b is not None and "text" in e, "on": e["on"], "scopes": e["scopes"],
                "name": b[2] if b else e["name"], "command": b[3] if b else e.get("command"),
                "text": e.get("text", b[4] if b else None),
            })
    return shown


def tools_bytes(row):
    """What the texts that are on count together."""
    return sum(MEMORY_BYTES if e["text"] is None else len(e["text"].encode("utf-8"))
               for e in tools_effective(row) if e["on"])


def tools_to_save(row):
    """What a writer checks besides the table."""
    if tools_bytes(row) > MAX_TEXTS:
        raise ToolsRefused("total")
    try:
        sealed_json(dict(row, kind="tools"))
    except Refused:
        raise ToolsRefused("size")


def tools_only_ticked(old, row):
    """credentials.md "A tick of the agent tools or of an MCP server": what
    `row` holds is `old`'s in other words of `on`, `scopes` and order, or a
    built-in entry with none of its own."""

    def words(e):
        return (e["id"], e.get("name"), e.get("command"), e.get("text"))

    for part in ("tools", "rules"):
        held = {words(e) for e in old[part]}
        for e in row[part]:
            if words(e) not in held and not (e["id"] in BUILT_IN_BY_ID and "text" not in e):
                return False
    return True


# An MCP server (credentials.md "MCP servers").
MCP_REASONS = {
    "name": "an MCP server's name is 1 to 32 of [A-Za-z0-9 _-], the first and last a letter or digit",
    "member": "an MCP server has a member it can't have",
    "length": "a member's value is a string of 1 to 4,096 bytes",
    "address": "an MCP server has either a url or a command",
    "url": "an MCP server's url is outside its rule",
    "command": "an MCP server's command is a program's name or absolute path",
    "args": "an MCP server's args are a JSON array of strings, absent when empty",
    "off": "an MCP server's off is 1",
    "headers": "an MCP server's headers are a JSON object of 1 to 16 header names and values",
    "query": "an MCP server's query is outside its rule",
    "env": "an MCP server's env is a JSON object of 1 to 16 variable names and values",
    "sse": "an MCP server of the type sse isn't taken",
    "placeholder": "a value of pasted MCP settings holds a placeholder",
    "not_object": "a server of pasted MCP settings isn't an object",
    "name_twice": "two pasted MCP servers have names agents would see as the same",
    "size": "pasted MCP settings are at most 65,536 bytes",
    "json": "pasted MCP settings aren't strict JSON",
    "servers": "pasted MCP settings hold no servers",
}


class McpRefused(Refused):
    """Which rule an MCP server breaks, which member, and which name in it."""

    def __init__(self, code, member=None, in_member=None):
        super().__init__("malformed", MCP_REASONS[code])
        self.code, self.member, self.in_member = code, member, in_member


def mcp_agent_name(name):
    """The name agents see."""
    return "atem_" + ascii_lower(name).replace(" ", "_")


def mcp_members(public, secret):
    """The members' rules, in the order the core applies them."""

    def strings(text, shape):
        ok, v = strict_json(text)
        if not ok or not isinstance(v, shape):
            return None
        items = list(v.values()) if shape is dict else v
        return v if all(isinstance(x, str) for x in items) else None

    def named(text, name_re, value_ok):
        v = strings(text, dict)
        return v is not None and 1 <= len(v) <= 16 and all(
            re.fullmatch(name_re, n) and value_ok(x) for n, x in v.items()
        )

    def header_value(x):
        return all(" " <= c <= "~" for c in x)

    for part, known in ((public, ("url", "command", "args", "off")), (secret, ("headers", "query", "env"))):
        for name, value in part.items():
            if name not in known:
                raise McpRefused("member", name)
            if not 1 <= len(value.encode("utf-8")) <= 4096:
                raise McpRefused("length", name)
    m = {**public, **secret}
    if ("url" in m) == ("command" in m):
        raise McpRefused("address")
    for name in ("args", "env") if "url" in m else ("headers", "query"):
        if name in m:
            raise McpRefused("member", name)
    if m.get("off", "1") != "1":
        raise McpRefused("off")
    if "url" in m:
        local = "headers" not in m and "query" not in m and url_ok(
            m["url"], "http://", lambda host: host in ("localhost", "127.0.0.1"))
        if not (base_url_ok(m["url"]) or local):
            raise McpRefused("url")
    else:
        command = m["command"]
        if ("/" in command and command[0] != "/") or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in command):
            raise McpRefused("command")
    if "args" in m:
        args = strings(m["args"], list)
        if not args or any("\0" in x for x in args):
            raise McpRefused("args")
    if "headers" in m:
        token = r"[A-Za-z0-9!#$%&'*+.^_`|~-]+"
        if not named(m["headers"], token, header_value) or len(
            {ascii_lower(n) for n in strings(m["headers"], dict)}
        ) != len(strings(m["headers"], dict)):
            raise McpRefused("headers")
    if "query" in m and re.fullmatch(r"[!\"$->@-~][!\"$-~]*", m["query"]) is None:
        raise McpRefused("query")
    if "env" in m and not named(m["env"], r"[A-Za-z_][A-Za-z0-9_]*", lambda x: "\0" not in x):
        raise McpRefused("env")


def mcp_check(name, public, secret):
    """An MCP server before it is saved."""
    if MCP_NAME_RE.fullmatch(name) is None:
        raise McpRefused("name")
    mcp_members(public, secret)


def mcp_split(address):
    """An address split at its first `?`: the url, and the query or None."""
    url, _, query = address.partition("?")
    mcp_members({"url": url}, {"query": query} if query else {})
    return url, query or None


def mcp_pasted(text):
    """A server's own instructions read: `[(name, the name's code or None,
    (public, secret) or the refusal)]`."""
    if len(text.encode("utf-8")) > 65536:
        raise McpRefused("size")
    ok, v = strict_json(text)
    if not ok:
        raise McpRefused("json")
    if not isinstance(v, dict):
        raise McpRefused("servers")
    for name in ("mcpServers", "servers"):
        if name in v:
            servers = v[name]
            break
    else:
        if isinstance(v.get("command"), str) or isinstance(v.get("url"), str):
            servers = {"": v}
        else:
            servers = {name: x for name, x in v.items() if isinstance(x, dict)}
    if not isinstance(servers, dict) or not any(isinstance(x, dict) for x in servers.values()):
        raise McpRefused("servers")

    def compact(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    def filled(value, member, in_member=None):
        if re.search(r"\$\{.*\}", value, re.DOTALL):
            raise McpRefused("placeholder", member, in_member)

    def read(server):
        if not isinstance(server, dict):
            raise McpRefused("not_object")
        if server.get("type") == "sse":
            raise McpRefused("sse")
        for name in server:
            if name not in ("type", "url", "headers", "command", "args", "env"):
                raise McpRefused("member", name)
        public, secret = {}, {}
        for name in ("url", "command"):
            if name in server:
                value = server[name]
                if not isinstance(value, str):
                    raise McpRefused(name)
                filled(value, "query" if name == "url" and "${" not in value.partition("?")[0] else name)
                public[name] = value
                if name == "url":
                    public[name], query = mcp_split(value)
                    if query:
                        secret["query"] = query
        for name, shape, part in (("args", list, public), ("headers", dict, secret), ("env", dict, secret)):
            if name in server:
                value = server[name]
                if not isinstance(value, shape):
                    raise McpRefused(name)
                if not all(isinstance(x, str) for x in (value.values() if shape is dict else value)):
                    raise McpRefused(name)
                for held, x in value.items() if shape is dict else ((None, x) for x in value):
                    filled(x, name, held)
                if value:
                    part[name] = compact(value)
        if "type" in server:
            other = {"stdio": "url", "http": "command", "streamable-http": "command", "streamableHttp": "command"}
            kind = server["type"] if isinstance(server["type"], str) else None
            if kind not in other or other[kind] in server:
                raise McpRefused("member", "type")
        mcp_members(public, secret)
        return public, secret

    out, seen = [], set()
    for name, server in servers.items():
        try:
            got, code = read(server), None
            if MCP_NAME_RE.fullmatch(name) is None:
                code = "name"
            elif mcp_agent_name(name) in seen:
                code = "name_twice"
            else:
                seen.add(mcp_agent_name(name))
        except McpRefused as r:
            got, code = r, None
        out.append((name, code, got))
    return out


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
    elif kind == "tools":
        if set(v) != {"v", "kind", "tools", "rules"}:
            refuse(exactly)
        return {"kind": "tools", **agent_tools(v["tools"], v["rules"])}
    else:
        refuse("a sealed value's kind is value, connection, names or tools")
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
    if kind == "tools" and scope_kind != "global":
        refuse("the agent tools are a row of the global scope")
    if kind == "connection" and is_mcp(ref):
        mcp_members(content["public"], content["secret"])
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

    def scopes_json(scopes):
        return arr(obj([("scope", jstr(k))] + ([] if i is None else [("id", jstr(i))])) for k, i in scopes)

    pairs = [("v", "1"), ("kind", jstr(content["kind"]))]
    if content["kind"] == "value":
        pairs.append(("value", jstr(content["value"])))
    elif content["kind"] == "connection":
        for part in ("public", "secret"):
            pairs.append((part, obj((k, jstr(v)) for k, v in sorted(content[part].items()))))
    elif content["kind"] == "tools":
        for part in ("tools", "rules"):
            entries = []
            for e in content[part]:
                fields = [(w, jstr(e[w])) for w in ("id", "name", "command") if w in e]
                fields += [("on", "true" if e["on"] else "false"), ("scopes", scopes_json(e["scopes"]))]
                fields += [("text", jstr(e["text"]))] if "text" in e else []
                entries.append(obj(fields))
            pairs.append((part, arr(entries)))
    else:
        entries = []
        for e in content["entries"]:
            fields = [("ref", jstr(e["ref"]))]
            if "service" in e:
                fields.append(("service", jstr(e["service"])))
            fields.append(("description", jstr(e["description"])))
            fields.append(("scopes", scopes_json(e["scopes"])))
            entries.append(obj(fields))
        defaults = []
        for d in content["defaults"]:
            fields = [("service", jstr(d["service"])), ("ref", jstr(d["ref"]))]
            if "group_id" in d:
                fields.append(("group_id", jstr(d["group_id"])))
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
    if content["kind"] == "tools":
        return {
            "kind": "tools",
            **{part: [dict(e, scopes=[scope_json(sc) for sc in e["scopes"]]) for e in content[part]]
               for part in ("tools", "rules")},
        }
    if content["kind"] != "names":
        return content
    return {
        "kind": "names",
        "entries": [dict(e, scopes=[scope_json(sc) for sc in e["scopes"]]) for e in content["entries"]],
        "defaults": content["defaults"],
    }


def named_value(value):
    return {"kind": "value", "value": value}


# ------------------------------------------------ the commit (a manager)

# The hosts of the committed device list.
HOSTS = {"dev-1": "current", "host-old": "removed"}


def check_counter(highest, counter):
    """What a manager may sign in a sequence whose highest verified counter
    is `highest`."""
    if counter > COUNTER_MAX:
        raise Refused("counter_refused", "counter is above 2^62")
    if counter <= highest:
        raise Refused("counter_refused", f"counter {counter} isn't above the highest verified {highest}")
    if counter - highest > 2**33:
        raise Refused(
            "counter_refused", f"counter {counter} is more than 2^33 above the highest verified {highest}"
        )


def open_c1(key, kid, text, aad):
    _, text_kid, payload = text.split(".", 2)
    if text_kid != kid:
        raise Refused("mismatch", "the c1. text's kid isn't its row's kid")
    raw = base64.b64decode(payload)
    try:
        return xchacha_open(key, raw[:24], raw[24:], aad).decode("utf-8")
    except Exception:
        raise Refused("mismatch", "the c1. text doesn't open")


def check_row(members, context, manifest, nhmac, row):
    """A stored row against its pinned manifest: the reader's own checks."""
    entry = manifest["entries"].get(nhmac)
    if entry is None:
        raise Refused("not_listed", "the name isn't in its manifest")
    r = verify_statement(
        members, "row", row["statement"], row["signature"], dict(context, value_c1=row["value_c1"])
    )
    if r["scope_hmac"] != manifest["scope_hmac"]:
        raise Refused("mismatch", "the row's scope_hmac isn't its manifest's")
    if (r["name_hmac"], r["version"], r["ct_hash"]) != (nhmac, entry[0], entry[1]):
        raise Refused("mismatch", "the row isn't its manifest entry")
    if r["kid"] != manifest["kid"]:
        raise Refused("mismatch", "the row's kid isn't its manifest's")
    if row["name_c1"].split(".")[1] != r["kid"]:
        raise Refused("mismatch", "the display name's c1. kid isn't the row's kid")
    if ct_hash(row["name_c1"]) != r["name_ct_hash"]:
        raise Refused("mismatch", "name_ct_hash isn't the SHA-256 of the display name's c1. text")


def sessions_ok(ids):
    return 1 <= len(ids) <= 32 and all(SESSION_RE.fullmatch(i) for i in ids) and len(set(ids)) == len(ids)


def list_entry(names, ref, scope):
    """The entry that names the row of `ref` in `scope`."""
    for e in names["entries"]:
        if ascii_lower(e["ref"]) == ascii_lower(ref) and scope in e["scopes"]:
            return e
    return None


def only_ticks(old, names):
    """credentials.md "A connection ticked as a whole": `names` is `old` with
    entries added, each a connection's with no scope, and nothing else
    changed (every entry `old` held as it was and in its order, the defaults
    the same)."""
    held = list(old["entries"])
    added = False
    for e in names["entries"]:
        if held and held[0] == e:
            held.pop(0)
        elif reference(e["ref"]) == "connection" and not e["scopes"]:
            added = True
        else:
            return False
    return added and not held and names["defaults"] == old["defaults"]


MAX_COMMIT_SIZE = 15 * 1024 * 1024


def granted_to(scope):
    """The current hosts a key may go to by the vectors' device list, which
    names no group (None: the index key)."""
    current = [h for h, state in HOSTS.items() if state == "current"]
    if scope is not None and scope[0] == "host":
        return [h for h in current if h == scope[1]]
    if scope is not None and scope[0] == "group":
        return []
    return current


def commit_size(account, signer, out):
    """What a commit puts into the Station's request (credentials.md "Scopes
    and keys"): each statement as base64 with its signature's 88
    characters, each c1. text, and each key's grant to every host it may go
    to, with its two sealed parts as base64."""

    def signed(statement):
        return len(b64(statement)) + len(b64(bytes(64)))

    size = sum(signed(r["statement"]) + len(r["value_c1"]) + len(r["name_c1"]) for r in out["rows"])
    size += sum(signed(m["statement"]) for m in out["manifests"]) + signed(out["directory"])
    for g in out["grants"]:
        for host in granted_to(g["scope"]):
            statement = grant_statement(account, signer, g["type"], host, bytes(32), g["kid"],
                                        g["scope_hmac"] or b"", g["dir_counter"], bytes(32))
            size += signed(statement) + len(b64(bytes(32))) + len(b64(bytes(48)))
    return size


def commit_model(members, account, signer, index, directory, states, changes, nonces):
    """One commit, as the core's builder makes it (credentials.md "The two
    kinds", "The list of names"; e2e-encryption.md "Writing", "Versions and
    counters"), in the builder's order.

    `index`: (key, kid). `directory`: {"statement", "signature"} or None.
    `states`: [{"scope": (kind, id), "key", "kid", "manifest": {"statement",
    "signature"}, "rows": [{"statement", "signature", "value_c1",
    "name_c1"}]}]. `changes`: ("put", scope, ref, content), ("delete", scope,
    ref), ("add_scope", scope, key, kid), ("delete_scope", scope),
    ("new_key", scope, key, kid), ("new_index_key", key, kid), ("names",
    list), ("tools", row), ("remove_sessions", scope, ref, ids). `nonces`: two per sealed
    row, the value's then the display name's, rows by scope_hmac then
    name_hmac (under a new index key, the new ones)."""
    index_key, index_kid = index
    context = {"account": account}
    nonces = iter(nonces)

    def refuse(reason, cls="malformed"):
        raise Refused(cls, reason)

    def hmac_of(scope):
        return scope_hmac(index_key, *scope)

    def name_of(scope, ref):
        return name_hmac(index_key, hmac_of(scope), ref)

    check_signer(members, signer)
    d = None
    if directory is not None:
        d = verify_statement(members, "directory", directory["statement"], directory["signature"], context)
        if d["index_kid"] != index_kid:
            refuse("the index key's kid isn't the directory's", "mismatch")
    if not changes:
        refuse("a commit changes something")

    def new_work(scope):
        return {"scope": scope, "state": None, "manifest": None, "rows": {}, "key": None,
                "added": False, "deleted": False, "changes": {}}

    # The state given, against the directory.
    work = {}
    for state in states:
        sh = hmac_of(state["scope"])
        m_bytes = state["manifest"]["statement"]
        m = verify_statement(members, "manifest", m_bytes, state["manifest"]["signature"], context)
        if m["scope_hmac"] != sh:
            refuse("a scope's manifest isn't that scope's under the index key", "mismatch")
        pin = d["entries"].get(sh) if d else None
        if pin != (m["counter"], sha256(m_bytes), m["kid"]):
            refuse("a scope's manifest isn't the directory's pin", "mismatch")
        if state["kid"] != m["kid"]:
            refuse("a scope's key isn't at its manifest's kid", "mismatch")
        w = new_work(state["scope"])
        w["state"], w["manifest"] = state, m
        for row in state["rows"]:
            nh = parse_row(row["statement"])["name_hmac"]
            check_row(members, context, m, nh, row)
            if nh in w["rows"]:
                refuse("a stored row is given once")
            w["rows"][nh] = row
        if sh in work:
            refuse("a scope's state is given once")
        work[sh] = w

    def entries_of(w):
        return w["manifest"]["entries"] if w["state"] else {}

    def open_row(w, sh, nh):
        """The committed row opened, (ref, content); None when not given."""
        row = w["rows"].get(nh)
        if w["state"] is None or row is None:
            return None
        key, kid = w["state"]["key"], w["state"]["kid"]
        version = w["manifest"]["entries"][nh][0]
        ref = open_c1(key, kid, row["name_c1"], name_aad(account, sh, kid, nh, version))
        text = open_c1(key, kid, row["value_c1"], value_aad(account, sh, kid, nh, version))
        try:
            reference(ref)
            content = sealed_value(text)
            sealed_check(content, ref, w["scope"][0])
        except Refused as r:
            raise Refused("mismatch", r.reason)
        return ref, content

    # A new index key: a commit for the whole account.
    new_index = next(((ch[1], ch[2]) for ch in changes if ch[0] == "new_index_key"), None)
    if new_index is not None:
        if sum(ch[0] not in ("delete_scope", "new_key") for ch in changes) != 1:
            refuse("beside a new index key a commit only deletes scopes and gives scopes new keys")
        if d is None:
            refuse("a new index key replaces a directory's: the account has no directory", "mismatch")
        if new_index[1] in {index_kid} | {pin[2] for pin in d["entries"].values()}:
            refuse("the new index key's kid was used before", "mismatch")
        for sh in sorted(d["entries"]):
            if sh not in work:
                refuse(f"a new index key renames every scope: the commit lacks {sh.hex()}", "mismatch")
        for sh in sorted(work):
            for nh in sorted(entries_of(work[sh])):
                if nh not in work[sh]["rows"]:
                    refuse(f"a new index key renames every row: the commit lacks {nh.hex()} of the scope {sh.hex()}",
                           "mismatch")

    # The scopes added, deleted and given a new key.
    once = "a scope is added, deleted or given a new key once"
    kids = {pin[2] for pin in d["entries"].values()} if d else set()
    for ch in changes:
        if ch[0] not in ("add_scope", "delete_scope", "new_key"):
            continue
        scope = ch[1]
        sh = hmac_of(scope)
        pinned = d is not None and sh in d["entries"]
        if ch[0] != "delete_scope":
            if ch[3] in kids:
                refuse("a scope key's kid is used once in the account")
            kids.add(ch[3])
        if ch[0] == "add_scope":
            if pinned:
                refuse("the directory already holds a scope the commit adds", "mismatch")
            if sh in work:
                refuse(once)
            work[sh] = dict(new_work(scope), added=True, key=(ch[2], ch[3]))
        elif ch[0] == "delete_scope":
            if not pinned:
                refuse("the directory doesn't hold a scope the commit deletes", "mismatch")
            w = work.setdefault(sh, new_work(scope))
            if w["deleted"] or w["key"]:
                refuse(once)
            w["deleted"] = True
        else:
            w = work.get(sh)
            if w is None:
                refuse("the commit lacks the state of a scope it changes")
            if w["added"] or w["deleted"] or w["key"]:
                refuse(once)
            w["key"] = (ch[2], ch[3])

    def not_a_list(ref):
        if reference(ref) == "names":
            refuse("the list of names is changed as the list")
        if reference(ref) == "tools":
            refuse("the agent tools are changed as a whole")

    def committed_global(ref, what):
        """The content of the global scope's committed row of `ref`, a list
        (`what` in words); None where there is none."""
        g = hmac_of(("global", None))
        if d is None or g not in d["entries"]:
            return None
        w = work.get(g)
        if w is None or w["state"] is None:
            refuse("the commit lacks the state of the global scope, which holds the list of names")
        nh = name_of(("global", None), ref)
        if nh not in w["manifest"]["entries"]:
            return None
        opened = open_row(w, g, nh)
        if opened is None:
            refuse(f"the commit lacks the stored row of {what}")
        return opened[1]

    # The rows put and deleted.
    new_list = None
    for ch in changes:
        op = ch[0]
        if op == "put":
            _, scope, ref, content = ch
            not_a_list(ref)
            sealed_check(content, ref, scope[0])
            asked = ("put", content)
        elif op == "delete":
            _, scope, ref = ch
            not_a_list(ref)
            asked = ("delete",)
        elif op == "names":
            new_list = ch[1]
            scope, ref = ("global", None), NAMES_LIST
            asked = ("put", dict(ch[1], kind="names"))
        elif op == "tools":
            tools_to_save(ch[1])
            scope, ref = ("global", None), TOOLS_LIST
            asked = ("put", dict(ch[1], kind="tools"))
        elif op == "remove_sessions":
            _, scope, ref, ended = ch
            if scope[0] != "host":
                refuse("only a row in a host scope carries sessions")
            if not sessions_ok(ended):
                refuse("sessions is 1 to 32 session ids, each once")
            asked = ("ended", ended)
        else:
            continue
        sh, nh = hmac_of(scope), name_of(scope, ref)
        w = work.get(sh)
        if w is None:
            refuse("the commit lacks the state of a scope it changes")
        if w["deleted"]:
            refuse("a deleted scope takes no other change")
        if asked[0] == "put":
            row = ("put", ref, asked[1])
        else:
            if nh not in entries_of(w):
                refuse("the name isn't in its manifest", "not_listed")
            row = ("delete",)
            if asked[0] == "ended":
                opened = open_row(w, sh, nh)
                if opened is None:
                    refuse("the commit lacks a stored row it needs")
                committed_ref, content = opened
                if "sessions" not in content:
                    refuse("the row carries no sessions", "mismatch")
                if not any(i in content["sessions"] for i in asked[1]):
                    refuse("the row carries none of those sessions", "mismatch")
                left = [i for i in content["sessions"] if i not in asked[1]]
                if left:
                    row = ("put", committed_ref, dict(content, sessions=left))
        if nh in w["changes"]:
            refuse("a row is changed once in a commit")
        w["changes"][nh] = row

    # The list of names describes the rows.
    ticked = False
    if any(ch[0] in ("put", "delete", "delete_scope", "names") for ch in changes):
        old = committed_global(NAMES_LIST, "the list of names") or {"entries": [], "defaults": []}
        old = {"entries": old["entries"], "defaults": old["defaults"]}
        names = new_list if new_list is not None else old
        put, gone, gone_scopes = {}, set(), set()
        for ch in changes:
            if ch[0] == "put":
                _, scope, ref, content = ch
                e = list_entry(names, ref, scope)
                if "sessions" in content:
                    if e is not None:
                        refuse("the list of names names a row the commit puts with sessions")
                    gone.add((scope, name_of(scope, ref)))
                    continue
                if e is None:
                    refuse("the list of names doesn't name a row the commit puts")
                if e["ref"] != ref:
                    refuse("a row's reference is spelled as its entry in the list of names")
                put[(scope, name_of(scope, ref))] = content
            elif ch[0] == "delete":
                _, scope, ref = ch
                if list_entry(names, ref, scope) is not None:
                    refuse("the list of names still names a row the commit deletes")
                gone.add((scope, name_of(scope, ref)))
            elif ch[0] == "delete_scope":
                gone_scopes.add(ch[1])
        for e in names["entries"]:
            if any(sc in gone_scopes for sc in e["scopes"]):
                refuse("the list of names still names a scope the commit deletes")
        if new_list is not None:
            for e in names["entries"]:
                for sc in e["scopes"]:
                    before = list_entry(old, e["ref"], sc)
                    unchanged = before is not None and before["ref"] == e["ref"]
                    if not unchanged and (sc, name_of(sc, e["ref"])) not in put:
                        refuse("the list of names names a row the commit doesn't write")
            for e in old["entries"]:
                for sc in e["scopes"]:
                    if (
                        list_entry(names, e["ref"], sc) is None
                        and sc not in gone_scopes
                        and (sc, name_of(sc, e["ref"])) not in gone
                    ):
                        refuse("the list of names drops a row the commit doesn't delete")
        for ch in changes:
            if ch[0] != "put" or reference(ch[2]) != "connection" or "sessions" in ch[3]:
                continue
            _, scope, ref, content = ch
            for e in names["entries"]:
                if ascii_lower(e["ref"]) != ascii_lower(ref):
                    continue
                for other in e["scopes"]:
                    if other != scope and put.get((other, name_of(other, ref))) != content:
                        refuse(
                            "a connection's rows are written together, one in each scope of its entries, "
                            "with the same content"
                        )
        # "A connection ticked as a whole": the list's change, alone.
        ticked = [ch[0] for ch in changes] == ["names"] and only_ticks(old, names)

    # "A tick of the agent tools or of an MCP server": the agent tools' row,
    # alone, over the committed one.
    for ch in changes:
        if ch[0] == "tools":
            old = committed_global(TOOLS_LIST, "the agent tools") or {"tools": [], "rules": []}
            ticked = len(changes) == 1 and tools_only_ticked(old, ch[1])

    def committed(ch):
        """The committed content of the row a change puts; None when the
        manifest doesn't list it or the commit wasn't given it."""
        sh, nh = hmac_of(ch[1]), name_of(ch[1], ch[2])
        opened = open_row(work[sh], sh, nh) if nh in entries_of(work[sh]) else None
        return opened and opened[1]

    def only_off(ch):
        """Whether a change puts an MCP server's committed row with only
        `off` changed."""
        if ch[0] != "put" or not is_mcp(ch[2]):
            return False
        before = committed(ch)

        def rest(content):
            public = {k: v for k, v in content["public"].items() if k != "off"}
            return public, content["secret"], sorted(content.get("sessions", []))

        return before is not None and rest(before) == rest(ch[3])

    # One MCP server's tick: its rows, and nothing beside them.
    switched = all(only_off(ch) for ch in changes) and len({ascii_lower(ch[2]) for ch in changes}) == 1

    # Which confirmation.
    routine = True
    for ch in changes:
        if switched or ch[0] == "remove_sessions" or (ch[0] in ("names", "tools") and ticked):
            continue
        if ch[0] == "put" and reference(ch[2]) == "connection":
            # Only the secret changes, and not an MCP server's: the committed
            # row, given, has the same public fields and the same sessions.
            before, content = committed(ch), ch[3]
            if (
                before is not None
                and not ascii_lower(ch[2]).startswith("mcp:")
                and before["public"] == content["public"]
                and sorted(before.get("sessions", [])) == sorted(content.get("sessions", []))
            ):
                continue
        routine = False

    # The statements.
    current = d["counter"] if d else 0
    dir_counter = current + 1
    check_counter(current, dir_counter)
    pins = dict(d["entries"]) if d else {}
    out = {"confirmation": "routine" if routine else "fresh", "rows": [], "deleted_rows": [],
           "manifests": [], "deleted_scopes": [], "grants": [], "index": new_index or index}
    if d is None or new_index:
        out["grants"].append({"type": "index", "scope": None, "scope_hmac": None, "kid": out["index"][1],
                              "dir_counter": dir_counter})
    # The scopes written, by their scope_hmac in this commit; a new index
    # key drops every scope_hmac the directory holds.
    written = {}
    for sh in sorted(work):
        w = work[sh]
        if new_index or w["deleted"]:
            del pins[sh]
            out["deleted_scopes"].append(sh)
        if not w["deleted"] and (new_index or w["changes"] or w["key"] is not None):
            written[scope_hmac(out["index"][0], *w["scope"])] = (sh, w)
    for sh in sorted(written):
        committed_sh, w = written[sh]
        key, kid = w["key"] or (w["state"]["key"], w["state"]["kid"])
        if w["state"] and not new_index:
            counter = w["manifest"]["counter"] + 1
            check_counter(w["manifest"]["counter"], counter)
        else:
            counter = dir_counter
        committed = entries_of(w)
        if new_index:
            # Each row's name under the new index key, with the committed one.
            names_changed = {}
            for nh in sorted(committed):
                ref, _ = open_row(w, committed_sh, nh)
                if name_hmac(index_key, committed_sh, ref) != nh:
                    refuse("a row's display name isn't its name", "mismatch")
                names_changed[name_hmac(new_index[0], sh, ref)] = nh
        else:
            every = set(committed) if w["key"] is not None else set()
            names_changed = {nh: nh for nh in set(w["changes"]) | every}
        entries = {} if new_index else dict(committed)
        for nh in sorted(names_changed):
            old = names_changed[nh]
            ch = w["changes"].get(old)
            if ch is not None and ch[0] == "delete":
                del entries[nh]
                out["deleted_rows"].append((sh, nh))
                continue
            if ch is not None:
                _, ref, content = ch
                version = committed[old][0] + 1 if old in committed else 1
            else:
                opened = open_row(w, committed_sh, old)
                if opened is None:
                    refuse("a new key seals every row of its scope again: the commit lacks one")
                ref, content = opened
                version = committed[old][0]
            sealed_check(content, ref, w["scope"][0])
            text = sealed_json(content)
            v_c1 = c1(kid, key, next(nonces), text.encode("utf-8"), value_aad(account, sh, kid, nh, version))
            n_c1 = c1(kid, key, next(nonces), ref.encode("utf-8"), name_aad(account, sh, kid, nh, version))
            entries[nh] = (version, ct_hash(v_c1))
            out["rows"].append({
                "scope": w["scope"], "scope_hmac": sh, "name_hmac": nh, "ref": ref, "content": content,
                "version": version, "value_c1": v_c1, "name_c1": n_c1,
                "statement": row_statement(account, signer, sh, kid, nh, version, ct_hash(v_c1), ct_hash(n_c1)),
            })
        if len(entries) > MAX_ENTRIES:
            refuse("more than 1,024 entries")
        statement = manifest_statement(account, signer, sh, kid, counter, [(nh, v, h) for nh, (v, h) in entries.items()])
        pins[sh] = (counter, sha256(statement), kid)
        out["manifests"].append({"scope": w["scope"], "scope_hmac": sh, "kid": kid, "key": key,
                                 "statement": statement})
        if w["key"] is not None or new_index:
            out["grants"].append({"type": "scope", "scope": w["scope"], "scope_hmac": sh, "kid": kid,
                                  "dir_counter": dir_counter})
    out["directory"] = directory_statement(account, signer, dir_counter, out["index"][1],
                                           [(sh, *pin) for sh, pin in pins.items()])
    out["size"] = commit_size(account, signer, out)
    if out["size"] > MAX_COMMIT_SIZE:
        refuse(f"a commit puts at most 15 MiB into its request, not {out['size']} bytes", "too_large")
    return out


def grant_model(members, account, signer, grant, key, kid, device_id, device_pub, ikm_e):
    """A key sealed to one host with its grant's statement:
    (encapped_key, ciphertext, statement)."""
    if kid != grant["kid"]:
        raise Refused("mismatch", "the key isn't at the grant's kid")
    if HOSTS.get(device_id) != "current":
        raise Refused("mismatch", "the device isn't a current host of the device list")
    if grant["scope"] is not None and grant["scope"][0] == "host" and grant["scope"][1] != device_id:
        raise Refused("mismatch", "a host scope's key is granted only to that host")
    scope = grant["scope_hmac"] or b""
    info = grant_info(account, grant["type"], device_id, device_pub, kid, scope)
    encapped, ciphertext = hpke_seal(device_pub, info, key, ikm_e)
    statement = grant_statement(account, signer, grant["type"], device_id, device_pub, kid, scope,
                                grant["dir_counter"], sealed_hash(encapped, ciphertext))
    parse_grant(statement)
    check_signer(members, signer)
    return encapped, ciphertext, statement


# --------------------------------------- who holds which key (the list)


def list_view(hosts, groups):
    """credentials.md "Scopes and keys": the current hosts and the live
    groups (id, hosts, repo keys) of a verified device list, read
    strictly. Returns (hosts, {group id: (hosts, repos)})."""

    def refuse(reason):
        raise Refused("malformed", reason)

    seen = set()
    for h in hosts:
        if ID_RE.fullmatch(h) is None or h in seen:
            refuse("a current host's id is by the id rule, there once")
        seen.add(h)
    out = {}
    for p in groups:
        if any(h not in seen for h in p["hosts"]) or len(set(p["hosts"])) != len(p["hosts"]):
            refuse("a group's hosts are current hosts, each once")
        if any(not scope_ok("repo", r) for r in p["repos"]) or len(set(p["repos"])) != len(p["repos"]):
            refuse("a group's repos are repo keys, each once")
        if not scope_ok("group", p["group_id"]) or p["group_id"] in out:
            refuse("a live group's id is a lowercase UUID v4, there once")
        out[p["group_id"]] = (set(p["hosts"]), set(p["repos"]))
    return seen, out


SCOPE_ORDER = {"global": 0, "host": 1, "group": 2, "repo": 3}


def scope_sort(scopes):
    """Scopes in the core's order: by kind (global, host, group, repo),
    then by id."""
    return sorted(scopes, key=lambda sc: (SCOPE_ORDER[sc[0]], sc[1] or ""))


def reach(view, host):
    """The scopes whose key a host is granted."""
    hosts, groups = view
    if host not in hosts:
        return set()
    out = {("global", None), ("host", host)}
    for pid, (members, repos) in groups.items():
        if host in members:
            out.add(("group", pid))
            out |= {("repo", r) for r in repos}
    return out


def keys_called_for(view, scopes):
    """Every current host with the scopes, among those the directory holds,
    whose key it is granted; each also holds the index grant."""
    return [
        {"host_id": h, "scopes": scope_sort(reach(view, h) & set(scopes))}
        for h in sorted(view[0])
    ]


def change_calls_for(before, after, scopes):
    """What a change of the list calls for among the directory's scopes: a
    new key where a host that held it no longer does, the scopes deleted (a
    removed group's, a removed host's own), and a new index key when a
    host left the list."""
    held = set(scopes)
    deleted = {
        sc for sc in held
        if (sc[0] == "host" and sc[1] in before[0] and sc[1] not in after[0])
        or (sc[0] == "group" and sc[1] in before[1] and sc[1] not in after[1])
    }
    lost = set()
    for h in before[0]:
        lost |= reach(before, h) - reach(after, h)
    return {
        "index_key": any(h not in after[0] for h in before[0]),
        "new_keys": scope_sort((held & lost) - deleted),
        "deleted": scope_sort(deleted),
    }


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
GROUP_ID = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3"
# The four scopes of the vectors, by kind.
SCOPE_IDS = {"global": None, "host": HOST_ID, "group": GROUP_ID, "repo": REPO_KEY}
SCOPE_KEYS = {
    "global": (b"\x13" * 32, "2a3b4c5d"),
    "repo": (b"\x14" * 32, "3c4d5e6f"),
    "host": (b"\x16" * 32, "5e6f7081"),
    "group": (b"\x17" * 32, "6f708192"),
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

    rotations, commits = build_commits(members)
    grants, grant_bytes = [], {}
    grants_in = [
        ("index", INDEX_KID, b"", INDEX_KEY, b"\xe1" * 32, DIR_COUNTER),
        ("scope", SCOPE_KEYS["global"][1], scopes["global"], SCOPE_KEYS["global"][0], b"\xe2" * 32, DIR_COUNTER),
        ("scope", SCOPE_KEYS["repo"][1], scopes["repo"], SCOPE_KEYS["repo"][0], b"\xe3" * 32, DIR_COUNTER),
        ("scope", NEXT_REPO_KEY[1], scopes["repo"], NEXT_REPO_KEY[0], b"\xe4" * 32, DIR_COUNTER),
    ]
    # The grants a host reads with after each new index key.
    for rotation in rotations:
        world, scope = rotation["after"], rotation["scope"]
        (index_key, index_kid), state = world["index"], world["scopes"][scope]
        counter = parse_directory(world["directory"]["statement"])["counter"]
        rotation["grant_refs"] = [len(grants_in), len(grants_in) + 1]
        grants_in += [
            ("index", index_kid, b"", index_key, bytes([0xE1 + len(grants_in)]) * 32, counter),
            ("scope", state["kid"], scope_hmac(index_key, *scope), state["key"],
             bytes([0xE2 + len(grants_in)]) * 32, counter),
        ]
    for kind, kid, scope, key, ikm_e, dir_counter in grants_in:
        info = grant_info(ACCOUNT, kind, DEVICE_ID, device_pub, kid, scope)
        encapped, ciphertext = hpke_seal(device_pub, info, key, ikm_e)
        assert hpke_open(DEVICE_SECRET, encapped, ciphertext, info) == key
        sealed = sealed_hash(encapped, ciphertext)
        statement = grant_statement(
            ACCOUNT, SIGNER, kind, DEVICE_ID, device_pub, kid, scope, dir_counter, sealed
        )
        grant_bytes.setdefault(kid, (statement, sealed))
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
                "dir_counter": dir_counter,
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
    reads = build_reads(members, context, scopes, rows, by_scope, manifest_bytes, pins, directory, grants, rotations)
    floor = build_floor(scopes, pins, directory)

    remotes = [
        "git@github.com:Agora-Build/DialF.git",
        "https://github.com/Agora-Build/DialF",
        "ssh://git@github.com:22/Agora-Build/DialF.git",
        "https://user:pass@github.com/Agora-Build/DialF.git/",
    ]
    remote_cases = []
    for url in remotes:
        key = repo_key_of_remote(url)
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
            "group_id": GROUP_ID,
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
        "agent_tools": build_agent_tools(),
        "mcp_servers": build_mcp_servers(),
        "commits": commits,
        "holders": build_holders(),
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
        ("group", None),
        ("group", REPO_KEY),
        ("group", GROUP_ID.upper()),
        ("group", GROUP_ID.replace("-4b8a-", "-1b8a-")),
        ("repo", None),
        ("repo", ""),
        ("repo", "local:scratch"),
        ("repo", "github.com/Agora-Build/DialF"),
        ("repo", "github.com"),
        ("repo", "github.com/agora-build/dialf.git"),
        ("repo", "github.com/agora-build/dialf/"),
        ("repo", "github.com:443/agora-build/dialf"),
        ("repo", "github.com/agora-build/dial f"),
        ("repo", "github.com/agora-build/dialf@v1"),
        ("Global", None),
        ("account", "x"),
    ]
    for kind, ident in invalid:
        assert not scope_ok(kind, ident), (kind, ident)
    orders = [
        {"repo": REPO_KEY, "group": GROUP_ID, "host": HOST_ID},
        {"repo": REPO_KEY, "group": None, "host": HOST_ID},
        {"repo": None, "group": GROUP_ID, "host": HOST_ID},
        {"repo": "local:scratch", "group": None, "host": HOST_ID},
        {"repo": REPO_KEY, "group": None, "host": None},
        {"repo": None, "group": None, "host": None},
    ]
    for o in orders:
        o["order"] = [
            {"scope": kind, "id": o[kind]}
            for kind in ("repo", "group", "host")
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
        "atem.tools",
        "Atem.TOOLS",
        "MCP:GitHub Copilot",
        "mcp:files-db_2",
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
        "MCP:api.example",
        "MCP:-a",
        "mcp:Caf\u00e9",
        "MCP:" + "n" * 33,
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
OTHER_GROUP_ID = "9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e"
APP_ID = "0123456789abcdef0123456789abcdef"
CERTIFICATE = "fedcba9876543210fedcba9876543210"


MCP_URL = {
    "kind": "connection",
    "public": {"url": "https://api.example.com/mcp/"},
    "secret": {"headers": '{"Authorization":"Bearer ghp-test"}', "query": "toolsets=repos&key=k-1"},
}
MCP_COMMAND = {
    "kind": "connection",
    "public": {"command": "npx", "args": '["-y","@example/db"]', "off": "1"},
    "secret": {"env": '{"DB_KEY":"k-2"}'},
}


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
        ("ONE_BYTE", "group", named_value("x")),
        ("Agora:Astation dev", "group", agora),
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
        ("atem.tools", "global", {"kind": "tools", "tools": [], "rules": []}),
        ("MCP:GitHub Copilot", "global", MCP_URL),
        ("mcp:files-db_2", "host", MCP_COMMAND),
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
        '{"rules":[],"tools":[{"scopes":[{"scope":"global"}],"on":false,"id":"files"}],"kind":"tools","v":1}',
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
        '{"v":1,"kind":"tools","tools":[]}',
        '{"v":1,"kind":"tools","tools":[],"rules":[],"sessions":["' + SESSION_A + '"]}',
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
        ("NAME", "group", for_session),
        ("NAME", "repo", for_session),
        ("atem.names", "host", sealed_json({"kind": "names", "entries": [], "defaults": []})),
        ("atem.names", "repo", sealed_json({"kind": "names", "entries": [], "defaults": []})),
        ("Agora:dev", "global", sealed_json(open_router)),
        ("agora:dev", "global", sealed_json({"kind": "connection", "public": {"app_id": APP_ID.upper()}, "secret": {}})),
        ("AGORA:dev", "global", sealed_json({"kind": "connection", "public": {"app_id": APP_ID[:31]}, "secret": {}})),
        ("Agora:dev", "global",
         sealed_json({"kind": "connection", "public": {"app_id": APP_ID}, "secret": {"certificate": "none"}})),
        ("NAME", "global", sealed_json({"kind": "tools", "tools": [], "rules": []})),
        ("atem.tools", "global", sealed_json({"kind": "names", "entries": [], "defaults": []})),
        ("atem.tools", "group", sealed_json({"kind": "tools", "tools": [], "rules": []})),
        ("MCP:work", "global", sealed_json(open_router)),
        ("mcp:work", "global", sealed_json({"kind": "connection", "public": {}, "secret": {}})),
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
    assert len({c["reason"] for c in refused_cases}) == 8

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
        ("group", "Agora:Astation dev", 2, agora),
        ("host", "OpenRouter:one session", 1, dict(open_router, sessions=[SESSION_A])),
        ("global", "atem.names", 4,
         {"kind": "names",
          "entries": [{"ref": "Agora:Astation dev", "description": "Test calls for Astation",
                       "scopes": [("group", GROUP_ID)]}],
          "defaults": [{"service": "Agora", "ref": "Agora:Astation dev"}]}),
        ("global", "atem.tools", 7, agent_tools(
            [{"id": "dialf", "on": True, "scopes": [{"scope": "host", "id": HOST_ID}]}],
            [{"id": "my-merges", "name": "One agent merges", "on": True, "scopes": [{"scope": "group", "id": GROUP_ID}],
              "text": "Only the agent on Truck merges pull requests."}]) | {"kind": "tools"}),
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
    group, other = ("group", GROUP_ID), ("group", OTHER_GROUP_ID)
    glob, host, repo = ("global", None), ("host", HOST_ID), ("repo", REPO_KEY)
    names = {
        "kind": "names",
        "entries": [
            {"ref": "Agora:Astation dev", "description": "Test calls for Astation", "scopes": [group, glob]},
            {"ref": "Agora:Playground", "description": "", "scopes": [other]},
            {"ref": "FISH_AUDIO_API_KEY", "service": "Fish Audio", "description": "Voices for the demo page",
             "scopes": [glob]},
            {"ref": "fish_audio_api_key", "service": "Fish Audio", "description": "The group's own", "scopes": [group]},
            {"ref": "OpenRouter:work", "description": "\u58f0\u7f51 \"quoted\"", "scopes": [repo, host]},
            {"ref": "DEPLOY_TOKEN", "description": "", "scopes": [host]},
            # Ticked as a whole: listed, with no row anywhere.
            {"ref": "ElevenLabs:studio", "description": "Voices for the studio", "scopes": []},
        ],
        "defaults": [
            {"service": "Agora", "ref": "Agora:Astation dev"},
            {"service": "agora", "ref": "agora:playground", "group_id": OTHER_GROUP_ID},
            {"service": "Fish Audio", "ref": "FISH_AUDIO_API_KEY", "group_id": GROUP_ID},
        ],
    }
    # One MCP server in two spellings is one name for agents; `-` is no `_`.
    servers = {
        "kind": "names",
        "entries": [{"ref": ref, "description": "", "scopes": [scope]} for ref, scope in (
            ("MCP:GitHub Copilot", glob), ("mcp:github copilot", group), ("MCP:GitHub-Copilot", glob))],
        "defaults": [],
    }
    text = sealed_json(names)
    valid = [
        {"json": sealed_json(c), "content": content_vector(c)}
        for c in (names, {"kind": "names", "entries": [], "defaults": []}, servers)
    ]

    def listed(entries, defaults=None):
        return json.dumps({"v": 1, "kind": "names", "entries": entries, "defaults": defaults or []},
                          ensure_ascii=False, separators=(",", ":"))

    def entry(ref="NAME", description="", scopes=None, **more):
        return dict({"ref": ref, "description": description, "scopes": scopes or [{"scope": "global"}]}, **more)

    def unscoped(ref):
        return {"ref": ref, "description": "", "scopes": []}

    two = [{"scope": "global"}, {"scope": "group", "id": GROUP_ID}]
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
        listed([entry("atem.tools")]),
        listed([entry("MCP:a.b")]),
        listed([unscoped("MCP:files")]),
        listed([entry("MCP:GitHub Copilot"), entry("mcp:github_copilot", scopes=two[1:])]),
        listed([entry("Agora:")]),
        listed([entry(scopes=[{"scope": "global"}] * 65)]),
        listed([entry(scopes=[{"scope": "global", "id": "x"}])]),
        listed([entry(scopes=[{"scope": "group"}])]),
        listed([entry(scopes=[{"scope": "group", "id": REPO_KEY}])]),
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
        listed([entry("Agora:dev", scopes=two), entry("agora:dev", scopes=[{"scope": "group", "id": GROUP_ID}])]),
        listed([unscoped("Agora:dev"), entry("agora:dev")]),
        listed([entry("Agora:dev", scopes=two), entry("NAME"), unscoped("Agora:dev")]),
        listed([unscoped("Agora:dev"), unscoped("AGORA:dev")]),
        listed([agora_entry], ["Agora"]),
        listed([agora_entry], [{"service": "Agora"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "scope": "global"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "group_id": 7}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:"}]),
        listed([agora_entry], [{"service": "Agora ", "ref": "Agora:dev"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "group_id": REPO_KEY}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:prod"}]),
        listed([agora_entry, entry("NAME", service="Fish Audio")], [{"service": "Agora", "ref": "NAME"}]),
        listed([agora_entry, entry("NAME")], [{"service": "Fish Audio", "ref": "NAME"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev"}, {"service": "AGORA", "ref": "agora:dev"}]),
        listed([agora_entry], [{"service": "Agora", "ref": "Agora:dev", "group_id": GROUP_ID}] * 2),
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
    assert len({c["reason"] for c in invalid_cases}) == 17

    # The counts' bounds, each list given by its rule and its JSON's hash
    # rather than in full: `entries` named N0000, N0001, … in the global
    # scope with an empty description; `defaults` for the service Agora and
    # the one entry Agora:dev (global), default i for the group
    # <i as 8 hex digits>-0000-4000-8000-000000000000.
    bounds = []
    for what, count in (("entries", 1024), ("entries", 1025), ("defaults", 256), ("defaults", 257)):
        if what == "entries":
            text_ = listed([entry(f"N{i:04d}") for i in range(count)])
        else:
            text_ = listed(
                [entry("Agora:dev")],
                [{"service": "Agora", "ref": "Agora:dev", "group_id": f"{i:08x}-0000-4000-8000-000000000000"}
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
    for service, group_id in [
        ("Agora", None),
        ("Agora", GROUP_ID),
        ("AGORA", OTHER_GROUP_ID),
        ("Fish Audio", None),
        ("fish audio", GROUP_ID),
        ("OpenRouter", GROUP_ID),
        ("Anthropic", None),
        ("DEPLOY_TOKEN", None),
        ("ElevenLabs", GROUP_ID),
    ]:
        alone.append(dict({"service": service, "group_id": group_id}, **service_alone(names, service, group_id)))
    words = ["FISH_AUDIO_API_KEY", "deploy_token", "Agora", "OpenRouter", "Agora:Astation dev", "atem.names",
             "NOT_LISTED", "not a name", "ElevenLabs"]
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


def build_agent_tools():
    """credentials.md "Agent tools": the built-in entries, what agents see
    of a row, and the rows a reader or a writer refuses."""
    everywhere = [{"scope": "global"}]

    def entry(ident, on=True, scopes=everywhere, **words):
        return {"id": ident, "on": on, "scopes": scopes, **words}

    def tool(ident="my-gh", **more):
        return entry(ident, **{"name": "GitHub command line", "command": "gh", "text": "Use gh.", **more})

    def rule(ident="my-merges", **more):
        return entry(ident, **{"name": "One agent merges", "text": "One agent merges.", **more})

    def without(e, *members):
        return {k: v for k, v in e.items() if k not in members}

    def row_json(tools, rules):
        return json.dumps({"v": 1, "kind": "tools", "tools": tools, "rules": rules}, ensure_ascii=False,
                          separators=(",", ":"))

    host, group = {"scope": "host", "id": HOST_ID}, {"scope": "group", "id": GROUP_ID}
    # The contract's own example, then rows at the edges of the table.
    rows = [
        ([entry("files"), entry("memory"), entry("dialf", scopes=[host]),
          tool(text="For issues and pull requests on GitHub, use gh. Start with gh --help.")],
         [entry("review"), rule(scopes=[group], text="Only the agent on Truck merges pull requests.")]),
        ([], []),
        # What the row lacks comes first; a changed text is the one agents see.
        ([tool(), entry("files", text="Zeig jede Datei \u58f0\u7f51 \U0001f600.")], [rule()]),
        ([entry("memory", on=False), entry("audictl"), entry("files", on=False)], [entry("review", on=False)]),
        ([tool("my-" + "9" * 29, name="\u58f0\u7f51" * 32, command="A" * 60 + "+._-", text="\u00e9" * 300,
               scopes=[{"scope": "group", "id": f"{i:08x}-0000-4000-8000-000000000000"} for i in range(64)])],
         [rule("my-", text="\u58f0" * 1000)]),
    ]
    effective = []
    for tools, rules in rows:
        row = agent_tools(tools, rules)
        tools_to_save(row)
        effective.append({
            "json": sealed_json(dict(row, kind="tools")),
            "effective": [dict(e, scopes=[scope_json(sc) for sc in e["scopes"]]) for e in tools_effective(row)],
            "bytes": tools_bytes(row),
        })
    assert effective[1]["bytes"] == sum(len(b[4]) for b in BUILT_IN if b[5] and b[4]) + MEMORY_BYTES

    # Rows the table refuses: a writer's check says which rule and which
    # entry, a reader refuses the row.
    refused_in = [
        ("tools_over_the_count", [tool(f"my-{i}") for i in range(33)], [], "count"),
        ("rules_over_the_count", [], [rule(f"my-{i}") for i in range(33)], "count"),
        ("an_empty_id", [entry("files"), tool("")], [], "id"),
        ("an_id_with_a_capital", [tool("my-GH")], [], "id"),
        ("an_id_too_long", [tool("my-" + "g" * 30)], [], "id"),
        ("an_id_nobody_knows", [entry("files"), entry("dialog")], [], "unknown_id"),
        ("a_built_in_rule_among_the_tools", [entry("review")], [], "unknown_id"),
        ("a_built_in_tool_among_the_rules", [], [rule(), entry("files")], "unknown_id"),
        ("an_id_twice", [entry("files"), tool(), entry("files")], [], "id_twice"),
        ("an_id_among_both", [tool("my-x")], [rule(), rule("my-x")], "id_twice"),
        ("a_built_in_name", [entry("files", name="Files")], [], "member"),
        ("a_built_in_command", [entry("dialf", command="dialf")], [], "member"),
        ("a_text_for_memory", [entry("memory", text="Remember.")], [], "member"),
        ("a_command_on_a_rule", [], [rule(command="gh")], "member"),
        ("no_name", [without(tool(), "name")], [], "name"),
        ("a_name_outside_its_rule", [tool(name=" gh")], [], "name"),
        ("no_command", [without(tool(), "command")], [], "command"),
        ("a_command_with_a_path", [tool(command="/usr/bin/gh")], [], "command"),
        ("a_command_with_an_argument", [tool(command="gh pr")], [], "command"),
        ("a_command_too_long", [tool(command="g" * 65)], [], "command"),
        ("no_text", [], [without(rule(), "text")], "text"),
        ("an_empty_text", [entry("files", text="")], [], "text"),
        ("a_tools_text_too_long", [tool(text="t" * 301)], [], "text"),
        ("a_rules_text_too_long", [], [rule(text="r" * 1001)], "text"),
        ("a_text_on_two_lines", [tool(text="Use gh.\nAlways.")], [], "text"),
        ("a_text_with_a_line_separator", [tool(text="Use gh.\u2028Always.")], [], "text"),
        ("a_text_with_a_control_character", [tool(text="Use\u0007 gh.")], [], "text"),
        ("a_text_with_a_format_character", [tool(text="Use \u202egh.")], [], "text"),
        ("a_text_that_is_not_nfc", [tool(text="Cafe\u0301")], [], "text"),
        ("a_text_with_the_blocks_mark", [tool(text="<!-- atem:memory:end -->")], [], "text"),
        ("no_scope", [tool(scopes=[])], [], "scopes"),
        ("a_scope_twice", [tool(scopes=[group, group])], [], "scopes"),
        ("scopes_over_the_count",
         [tool(scopes=[{"scope": "host", "id": f"h{i}"} for i in range(65)])], [], "scopes"),
    ]
    refused = []
    for name, tools, rules, code in refused_in:
        try:
            agent_tools(tools, rules)
        except ToolsRefused as x:
            assert x.code == code, (name, x.code)
            refused.append({"name": name, "json": row_json(tools, rules), "code": x.code, "kind": x.kind,
                            "index": x.index, "reason": x.reason})
        else:
            raise AssertionError(f"{name}: not refused")
    assert {c["code"] for c in refused} == set(TOOLS_REASONS) - {"total", "size"}
    # The limit of the texts that are on, a writer's rule: a row over it reads.
    fills = [rule(f"my-{i}", text="r" * 1000) for i in range(7)]
    left = MAX_TEXTS - tools_bytes(agent_tools([], fills))
    limit = {"bytes": MAX_TEXTS, "memory": MEMORY_BYTES, "rows": []}
    for more in (0, 1):
        row = agent_tools([], fills + [rule("my-last", text="r" * (left + more))])
        case = {"json": sealed_json(dict(row, kind="tools")), "bytes": tools_bytes(row)}
        try:
            tools_to_save(row)
        except ToolsRefused as x:
            case.update(code=x.code, reason=x.reason)
        limit["rows"].append(case)
    assert [c.get("code") for c in limit["rows"]] == [None, "total"]

    # What only a reader can be given.
    invalid = []
    for text in [
        row_json({}, []),
        row_json([], None),
        row_json(["files"], []),
        row_json([without(entry("files"), "on")], []),
        row_json([entry("files", on=1)], []),
        row_json([entry("files", on="true")], []),
        row_json([entry("files", on=None)], []),
        row_json([entry("files", note="x")], []),
        row_json([entry("files", text=None)], []),
        row_json([entry(7)], []),
        row_json([entry("files", scopes={"scope": "global"})], []),
        row_json([entry("files", scopes=["global"])], []),
        row_json([entry("files", scopes=[{"scope": "global", "id": "x"}])], []),
        row_json([entry("files", scopes=[{"scope": "group", "id": REPO_KEY}])], []),
    ]:
        try:
            sealed_value(text)
        except Refused as x:
            invalid.append({"json": text, "reason": x.reason})
        else:
            raise AssertionError(f"{text!r} is a row of agent tools")
    assert len({c["reason"] for c in invalid}) == 3
    return {
        "built_in": [dict(zip(("id", "kind", "name", "command", "text", "on"), b)) for b in BUILT_IN],
        "rows": effective,
        "refused": refused,
        "limit": limit,
        "invalid": invalid,
    }


def build_mcp_servers():
    """credentials.md "MCP servers": the name agents see, a server's members,
    an address split, and a server's settings as its own instructions print
    them."""
    names = ["GitHub Copilot", "a", "Files-DB_2", "n" * 32]
    obj = json.dumps
    header = '{"Authorization":"Bearer t"}'
    long_url = "https://example.com/" + "p" * 2028
    valid = [
        ({"url": "https://example.com/mcp"}, {}),
        ({"url": "https://example.com/mcp", "off": "1"}, {"headers": header, "query": "a=b&c=d?e"}),
        ({"url": "http://localhost:3845/mcp"}, {}),
        ({"url": "http://127.0.0.1/"}, {}),
        ({"url": long_url}, {}),
        ({"url": "https://example.com"}, {"headers": obj({f"X-{i}": " v~" for i in range(16)})}),
        ({"url": "https://example.com"}, {"headers": ' { "X-Empty" : "" } '}),
        ({"command": "npx", "args": '["-y","@example/db","","\u58f0"]'}, {"env": '{"_K9":"","k":"\u58f0\u7f51\\n"}'}),
        ({"command": "/opt/My Tools/server"}, {}),
    ]
    for public, secret in valid:
        mcp_check("work", public, secret)
    url, command = {"url": "https://example.com/mcp"}, {"command": "npx"}
    refused_in = [
        ("a.b", url, {}, "name", None),
        (" a", url, {}, "name", None),
        ("", url, {}, "name", None),
        ("n" * 33, url, {}, "name", None),
        ("work", {**url, "region": "eu"}, {}, "member", "region"),
        ("work", {**url, "headers": header}, {}, "member", "headers"),
        ("work", url, {"api_key": "k"}, "member", "api_key"),
        ("work", {**url, "args": '["x"]'}, {}, "member", "args"),
        ("work", url, {"env": '{"K":"v"}'}, "member", "env"),
        ("work", command, {"headers": header}, "member", "headers"),
        ("work", command, {"query": "a=b"}, "member", "query"),
        ("work", {"url": ""}, {}, "length", "url"),
        ("work", {"command": "c" * 4097}, {}, "length", "command"),
        ("work", url, {"query": ""}, "length", "query"),
        ("work", {}, {}, "address", None),
        ("work", {**url, **command}, {}, "address", None),
        ("work", {**url, "off": "0"}, {}, "off", None),
        ("work", {"url": "example.com/mcp"}, {}, "url", None),
        ("work", {"url": "https://example.com/mcp?key=k"}, {}, "url", None),
        ("work", {"url": "https://127.0.0.1/mcp"}, {}, "url", None),
        ("work", {"url": "http://example.com/mcp"}, {}, "url", None),
        ("work", {"url": "http://127.0.0.2/mcp"}, {}, "url", None),
        ("work", {"url": "http://localhost/mcp"}, {"headers": header}, "url", None),
        ("work", {"url": "http://localhost/mcp"}, {"query": "a=b"}, "url", None),
        ("work", {"url": long_url + "p"}, {}, "url", None),
        ("work", {"command": "./server"}, {}, "command", None),
        ("work", {"command": "bin/server"}, {}, "command", None),
        ("work", {"command": "npx\n"}, {}, "command", None),
        ("work", {**command, "args": "-y"}, {}, "args", None),
        ("work", {**command, "args": "[]"}, {}, "args", None),
        ("work", {**command, "args": "[1]"}, {}, "args", None),
        ("work", {**command, "args": '{"0":"-y"}'}, {}, "args", None),
        ("work", {**command, "args": '["a\\u0000"]'}, {}, "args", None),
        ("work", url, {"headers": "Authorization: Bearer t"}, "headers", None),
        ("work", url, {"headers": "{}"}, "headers", None),
        ("work", url, {"headers": '["a"]'}, "headers", None),
        ("work", url, {"headers": '{"X":1}'}, "headers", None),
        ("work", url, {"headers": '{"X Y":"v"}'}, "headers", None),
        ("work", url, {"headers": '{"":"v"}'}, "headers", None),
        ("work", url, {"headers": '{"X":"a\\r\\nY: b"}'}, "headers", None),
        ("work", url, {"headers": '{"X":"\u00e9"}'}, "headers", None),
        ("work", url, {"headers": '{"X":"a\\tb"}'}, "headers", None),
        ("work", url, {"headers": '{"X-Key":"a","x-key":"b"}'}, "headers", None),
        ("work", url, {"headers": obj({f"X-{i}": "v" for i in range(17)})}, "headers", None),
        ("work", url, {"query": "?a=b"}, "query", None),
        ("work", url, {"query": "a=b#c"}, "query", None),
        ("work", url, {"query": "a=b c"}, "query", None),
        ("work", command, {"env": "K=v"}, "env", None),
        ("work", command, {"env": "{}"}, "env", None),
        ("work", command, {"env": '{"9K":"v"}'}, "env", None),
        ("work", command, {"env": '{"A-B":"v"}'}, "env", None),
        ("work", command, {"env": '{"K":true}'}, "env", None),
        ("work", command, {"env": '{"K":"a\\u0000"}'}, "env", None),
        ("work", command, {"env": obj({f"K{i}": "v" for i in range(17)})}, "env", None),
    ]
    refused = []
    for name, public, secret, code, member in refused_in:
        try:
            mcp_check(name, public, secret)
        except McpRefused as x:
            assert (x.code, x.member) == (code, member), (name, public, secret, x.code, x.member)
            refused.append({"name": name, "public": public, "secret": secret, "code": code, "member": member,
                            "reason": x.reason})
        else:
            raise AssertionError(f"{name} {public} {secret}: not refused")

    addresses = []
    for address in [
        "https://api.example.com/mcp/?toolsets=repos&k=1?2",
        "https://example.com/mcp",
        "https://example.com/mcp?",
        "http://localhost:3845/mcp",
        # Typed text may hold what a pasted value may not.
        "https://example.com/mcp?key=${KEY}",
        "http://localhost:3845/mcp?key=k",
        "http://example.com/mcp",
        "https://example.com/mcp#a?b",
        "https://example.com/mcp?a#b",
        "https://example.com/mcp?a b",
        "?a=b",
        "https://example.com/mcp?" + "k" * 4097,
    ]:
        try:
            split_url, query = mcp_split(address)
            addresses.append({"address": address, "url": split_url, "query": query})
        except McpRefused as x:
            addresses.append({"address": address, "code": x.code, "member": x.member})

    pasted = []
    for text in [
        '{"mcpServers":{"github":{"type":"http","url":"https://api.example.com/mcp/?toolsets=repos&k=1?2",'
        '"headers":{"Authorization":"Bearer t","X-A":"\\u0062"}}}}',
        '{\n  "inputs": [{"id":"key"}],\n  "servers": {\n    "db": {"type":"stdio","command":"npx",'
        '"args":["-y","@example/db","a\\"b"],"env":{"DB_KEY":"\\u58f0","B":""}}\n  }\n}\n',
        '{"b":{"url":"http://localhost:3845/mcp?","headers":{}},"a":{"command":"/opt/server","args":[],"env":{}}}',
        '{"one":{"type":"streamable-http","url":"https://a.example"},"two":{"type":"streamableHttp",'
        '"url":"https://b.example"}}',
        # One that can't be taken over leaves the others as they are.
        '{"mcpServers":{"ok":{"command":"uvx"},"old":{"type":"sse","url":"https://example.com/sse"},'
        '"where":{"command":"uvx","cwd":"/srv"},"kind":{"type":"ws","url":"https://example.com"},'
        '"mixed":{"type":"stdio","url":"https://example.com"},"other":{"type":"http","command":"uvx"},'
        '"none":{},"both":{"url":"https://example.com","command":"uvx"},"typed":{"type":7,"command":"uvx"},'
        '"address":{"url":7},"line":{"command":["uvx"]},"list":{"command":"uvx","args":"-y"},'
        '"number":{"command":"uvx","env":{"PORT":3000}},"plain":{"url":"http://example.com"},'
        '"head":{"url":"https://example.com","headers":["a"]},"part":{"url":"https://example.com?a#b"},'
        '"crossed":{"command":"uvx","headers":{"X":"v"}},"Not a.name":{"command":"uvx"}}}',
        # A name that isn't allowed, or that agents would see as an earlier
        # server's: the settings are given all the same.
        '{"@21st-dev/magic":{"command":"npx","args":["-y","@21st-dev/magic"]},'
        '"context7.v2":{"url":"https://example.com/mcp"},"Files DB":{"command":"uvx"},'
        '"files_db":{"command":"npx"},"files-db":{"command":"npx"},"Git Hub":{"type":"sse"},'
        '"git_hub":{"command":"npx"},"GIT_HUB":{"command":"uvx"}}',
        # Placeholders, and what only looks like one.
        '{"mcpServers":{"header":{"url":"https://example.com","headers":{"X-Team":"a",'
        '"Authorization":"Bearer ${API_KEY}"}},"asked":{"url":"https://example.com",'
        '"headers":{"X-Key":"${input:token}"}},"default":{"command":"uvx","env":{"A":"","KEY":"${API_KEY:-default}"}},'
        '"host":{"url":"https://${HOST}/mcp?key=${KEY}"},"query":{"url":"https://example.com/mcp?key=${KEY}"},'
        '"argument":{"command":"uvx","args":["--key","a ${KEY}"]},"program":{"command":"${HOME}/bin/server"},'
        '"none":{"command":"uvx","args":["$KEY","${KEY","}{KEY}"],"env":{"K":"$KEY"}}}}',
        # A private key as a variable, and an empty one.
        '{"a":{"command":"uvx","env":{"KEY":"-----BEGIN KEY-----\\nAb+/=\\r\\n\\t-----END KEY-----\\n","EMPTY":""}}}',
        # What isn't an object: a server's own refusal in a list of servers,
        # a note beside bare ones.
        '{"mcpServers":{"ok":{"command":"uvx"},"text":"uvx","list":["uvx"],"nothing":null}}',
        '{"$schema":"https://example.com/mcp.json","ok":{"command":"uvx"},"notes":["a"],"version":1}',
        # One server without its name, and a name that only looks like it.
        '{"command":"npx","args":["-y","@example/db"],"env":{"DB_KEY":"k"}}',
        '{"type":"http","url":"https://example.com/mcp?k=1","headers":{"Authorization":"Bearer t"}}',
        '{"command":"uvx","env":{"KEY":"${API_KEY}"}}',
        '{"command":{"command":"uvx"}}',
        "",
        "not JSON",
        '{"a":{"command":"uvx"}} // the server',
        '{"a":{"command":"uvx","command":"npx"}}',
        "[]",
        "{}",
        '{"mcpServers":{}}',
        '{"mcpServers":[]}',
        '{"mcpServers":{"a":"uvx"}}',
        '{"command":["uvx"],"args":["-y"]}',
    ]:
        case = {"text": text}
        try:
            case["servers"] = [
                {"name": name, "code": got.code, "member": got.member, "in_member": got.in_member}
                if isinstance(got, McpRefused)
                else {"name": name, "name_code": name_code, "public": got[0], "secret": got[1]}
                for name, name_code, got in mcp_pasted(text)
            ]
        except McpRefused as x:
            case["code"] = x.code
        pasted.append(case)
    codes = {c["code"] for c in refused} | {c["code"] for c in pasted if "code" in c} | {
        x.get("code", x.get("name_code")) for c in pasted for x in c.get("servers", [])} - {None}
    assert codes == set(MCP_REASONS) - {"size"}
    return {
        "agent_names": [{"name": n, "agent_name": mcp_agent_name(n)} for n in names],
        "valid": [{"public": public, "secret": secret} for public, secret in valid],
        "refused": refused,
        "addresses": addresses,
        "pasted": pasted,
    }


def build_commits(members):
    """A manager's commits (credentials.md "The two kinds", "The list of
    names", "Scopes and keys"; e2e-encryption.md "Writing"): each case is
    one commit built on a state, with what the builder is given and what it
    makes, byte for byte with the case's nonces. `cases` is one history, each
    built on the state the one before left; `refused` are commits the
    builder refuses; `grants` seal a commit's keys to a host; `held` name a
    key a committed directory pins."""
    index = (INDEX_KEY, INDEX_KID)
    G, P, H, R = ("global", None), ("group", GROUP_ID), ("host", HOST_ID), ("repo", REPO_KEY)
    keys = {G: SCOPE_KEYS["global"], P: SCOPE_KEYS["group"], H: SCOPE_KEYS["host"], R: SCOPE_KEYS["repo"]}
    next_group_key = (b"\x18" * 32, "708192a3")
    conn = "Agora:Astation dev"
    fish = "FISH_AUDIO_API_KEY"

    def agora(certificate):
        return {"kind": "connection", "public": {"app_id": APP_ID}, "secret": {"certificate": certificate}}

    def listed(entries, defaults=()):
        return names_list(
            [dict(e, scopes=[scope_json(sc) for sc in e["scopes"]]) for e in entries], list(defaults)
        )

    conn_entry = {"ref": conn, "description": "Test calls for Astation", "scopes": [P]}
    fish_entry = {"ref": fish, "service": "Fish Audio", "description": "Voices for the demo page", "scopes": [G]}
    fish_copy = {"ref": fish, "service": "Fish Audio", "description": "Voices, the group's own key", "scopes": [P]}
    agora_default = {"service": "Agora", "ref": conn}
    list_1 = listed([conn_entry, fish_entry], [agora_default])
    list_2 = listed([conn_entry, fish_entry, fish_copy], [agora_default])
    list_3 = listed([fish_entry])
    list_4 = listed([])

    # The world: what the Station holds after each commit.
    def empty_world():
        return {"index": index, "directory": None, "scopes": {}}

    def signed(statement, signer=SIGNER):
        return {"statement": statement, "signature": sign_as(signer, statement)}

    def state_of(world, scope, refs):
        """A scope's state as a commit is given it, with the stored rows of
        `refs` ("all": every row)."""
        s = world["scopes"][scope]
        rows = [r for r in s["rows"].values() if refs == "all" or r["ref"] in refs]
        assert refs == "all" or len(rows) == len(refs), (scope, refs)
        return {
            "scope": scope, "key": s["key"], "kid": s["kid"], "manifest": s["manifest"],
            "rows": [{k: r[k] for k in ("statement", "signature", "value_c1", "name_c1")} for r in rows],
        }

    def apply(world, changes, out, signer=SIGNER):
        """The world after a commit."""
        before = world["index"][0]
        world = {"index": out["index"], "directory": signed(out["directory"], signer),
                 "scopes": {sc: dict(s, rows=dict(s["rows"])) for sc, s in world["scopes"].items()}}
        for sh in out["deleted_scopes"]:
            scope = next(sc for sc in world["scopes"] if scope_hmac(before, *sc) == sh)
            del world["scopes"][scope]
        for m in out["manifests"]:
            s = world["scopes"].setdefault(m["scope"], {"rows": {}})
            s.update(key=m["key"], kid=m["kid"], manifest=signed(m["statement"], signer))
        for sh, nh in out["deleted_rows"]:
            scope = next(sc for sc in world["scopes"] if scope_hmac(before, *sc) == sh)
            del world["scopes"][scope]["rows"][nh]
        for r in out["rows"]:
            world["scopes"][r["scope"]]["rows"][r["name_hmac"]] = dict(
                signed(r["statement"], signer), ref=r["ref"], value_c1=r["value_c1"], name_c1=r["name_c1"]
            )
        # What a reader takes: every manifest is its directory's pin, every row its manifest's entry.
        context = {"account": ACCOUNT}
        d = verify_statement(members, "directory", world["directory"]["statement"],
                             world["directory"]["signature"], context)
        assert d["index_kid"] == world["index"][1]
        assert set(d["entries"]) == {scope_hmac(world["index"][0], *sc) for sc in world["scopes"]}
        for sc, s in world["scopes"].items():
            m = verify_statement(members, "manifest", s["manifest"]["statement"], s["manifest"]["signature"], context)
            assert d["entries"][m["scope_hmac"]] == (m["counter"], sha256(s["manifest"]["statement"]), m["kid"])
            assert set(m["entries"]) == set(s["rows"])
            for nh, row in s["rows"].items():
                check_row(members, context, m, nh, row)
        return world

    def change_vector(ch):
        op = ch[0]
        if op in ("names", "tools"):
            return {"change": op, "content": content_vector(dict(ch[1], kind=op))}
        if op == "new_index_key":
            return {"change": op, "key": ch[1].hex(), "kid": ch[2]}
        out = {"change": op, "scope": scope_json(ch[1])}
        if op in ("put", "delete", "remove_sessions"):
            out["ref"] = ch[2]
        if op == "put":
            out["content"] = content_vector(ch[3])
        if op in ("add_scope", "new_key"):
            out.update(key=ch[2].hex(), kid=ch[3])
        if op == "remove_sessions":
            out["sessions"] = ch[3]
        return out

    def hexed(part):
        return {"statement": part["statement"].hex(), "signature": part["signature"].hex()}

    def case_vector(name, about, world, given, changes, nonces, signer, pinned_by=None):
        states = [state_of(world, scope, refs) for scope, refs in given]
        return states, {
            "name": name,
            "about": about,
            "signer": signer,
            "directory": hexed(world["directory"]) if world["directory"] else None,
            "scopes": [
                dict(
                    {"scope": scope_json(s["scope"]), "key": s["key"].hex(), "kid": s["kid"],
                     "manifest": hexed(s["manifest"]),
                     "rows": [dict(hexed(r), value_c1=r["value_c1"], name_c1=r["name_c1"]) for r in s["rows"]]},
                    **({"pinned_by": hexed(pinned_by)} if pinned_by else {}),
                )
                for s in states
            ],
            "changes": [change_vector(ch) for ch in changes],
            "nonces": [n.hex() for n in nonces],
        }

    def unrecorded(world, given, changes, tag):
        """The world after a commit the history doesn't record."""
        nonces = [bytes([tag]) * 23 + bytes([i]) for i in range(16)]
        states = [state_of(world, scope, refs) for scope, refs in given]
        out = commit_model(members, ACCOUNT, SIGNER, index, world["directory"], states, changes, nonces)
        return apply(world, changes, out)

    def another_writer(world, ref, text, tag):
        """The world after a writer that isn't the core's builder put `text`
        as global's row `ref`, each statement signed on its own: the row, the
        global scope's manifest and the directory, by the counter rules, with
        none of the builder's rules about what the row may hold."""
        s = world["scopes"][G]
        key, kid = s["key"], s["kid"]
        m = parse_manifest(s["manifest"]["statement"])
        d = parse_directory(world["directory"]["statement"])
        sh = scope_hmac(INDEX_KEY, *G)
        nh = name_hmac(INDEX_KEY, sh, ref)
        version = m["entries"].get(nh, (0,))[0] + 1
        v_c1 = c1(kid, key, bytes([tag]) * 23 + b"\x00", text.encode("utf-8"),
                  value_aad(ACCOUNT, sh, kid, nh, version))
        n_c1 = c1(kid, key, bytes([tag]) * 23 + b"\x01", ref.encode("utf-8"),
                  name_aad(ACCOUNT, sh, kid, nh, version))
        entries = dict(m["entries"])
        entries[nh] = (version, ct_hash(v_c1))
        manifest = manifest_statement(ACCOUNT, SIGNER, sh, kid, m["counter"] + 1,
                                      [(n, v, h) for n, (v, h) in entries.items()])
        pins = dict(d["entries"])
        pins[sh] = (m["counter"] + 1, sha256(manifest), kid)
        directory = directory_statement(ACCOUNT, SIGNER, d["counter"] + 1, INDEX_KID,
                                        [(x, *pin) for x, pin in pins.items()])
        return apply(world, [], {
            "index": index, "directory": directory, "deleted_scopes": [], "deleted_rows": [],
            "manifests": [{"scope": G, "scope_hmac": sh, "kid": kid, "key": key, "statement": manifest}],
            "rows": [{"scope": G, "name_hmac": nh, "ref": ref, "value_c1": v_c1, "name_c1": n_c1,
                      "statement": row_statement(ACCOUNT, SIGNER, sh, kid, nh, version, ct_hash(v_c1),
                                                 ct_hash(n_c1))}],
        })

    cases, worlds = [], {}

    def commit(name, about, world, given, changes, confirmation, rows):
        """One commit of the history: its vector, and the world after it."""
        nonces = [bytes([0x40 + len(cases)]) * 23 + bytes([i]) for i in range(2 * rows)]
        states, vector = case_vector(name, about, world, given, changes, nonces, SIGNER)
        out = commit_model(members, ACCOUNT, SIGNER, index, world["directory"], states, changes, nonces)
        assert out["confirmation"] == confirmation, (name, out["confirmation"])
        assert len(out["rows"]) == rows, (name, len(out["rows"]))
        vector["expect"] = {
            "confirmation": out["confirmation"],
            "rows": [
                {"scope": scope_json(r["scope"]), "scope_hmac": r["scope_hmac"].hex(),
                 "name_hmac": r["name_hmac"].hex(), "version": r["version"],
                 "value_c1": r["value_c1"], "name_c1": r["name_c1"],
                 "statement": r["statement"].hex(), "signature": sign(r["statement"]).hex()}
                for r in out["rows"]
            ],
            "deleted_rows": [{"scope_hmac": sh.hex(), "name_hmac": nh.hex()} for sh, nh in out["deleted_rows"]],
            "manifests": [
                {"statement": m["statement"].hex(), "signature": sign(m["statement"]).hex()}
                for m in out["manifests"]
            ],
            "deleted_scopes": [sh.hex() for sh in out["deleted_scopes"]],
            "directory": {"statement": out["directory"].hex(), "signature": sign(out["directory"]).hex()},
            "grants": [
                {"type": g["type"], "scope": scope_json(g["scope"]) if g["scope"] else None,
                 "scope_hmac": g["scope_hmac"].hex() if g["scope_hmac"] else None,
                 "kid": g["kid"], "dir_counter": g["dir_counter"]}
                for g in out["grants"]
            ],
            "size": out["size"],
        }
        cases.append(vector)
        worlds[name] = apply(world, changes, out)
        return out

    def counters(world):
        d = parse_directory(world["directory"]["statement"])
        return d["counter"], {
            sc: parse_manifest(s["manifest"]["statement"])["counter"] for sc, s in world["scopes"].items()
        }

    first = commit(
        "first",
        "The account's first commit, with no directory yet: the global scope and a group's, the list of "
        "names, a named value in global and an Agora connection in the group. Every counter is 1; the "
        "index key and both scope keys are to grant.",
        empty_world(), [],
        [("add_scope", G, *keys[G]), ("add_scope", P, *keys[P]), ("names", list_1),
         ("put", G, fish, named_value("fa-key-1")), ("put", P, conn, agora(CERTIFICATE))],
        "fresh", 3,
    )
    assert [g["type"] for g in first["grants"]] == ["index", "scope", "scope"]
    assert counters(worlds["first"]) == (1, {G: 1, P: 1})
    commit(
        "a_new_key_from_the_service",
        "Routine: the service handed over a new key, so the connection gets its next version in the one "
        "scope its entry names, the list unchanged. The builder reads the list from the global scope's "
        "state, which the commit doesn't touch, and opens the committed row, given with the group's "
        "state: the same public fields, sessions in neither, so only the secret changes. Only the row, "
        "the group's manifest and the directory are signed.",
        worlds["first"], [(G, [NAMES_LIST]), (P, [conn])],
        [("put", P, conn, agora("0f1e2d3c4b5a69788796a5b4c3d2e1f0"))],
        "routine", 1,
    )
    assert counters(worlds["a_new_key_from_the_service"]) == (2, {G: 1, P: 2})
    host_scope = commit(
        "for_two_sessions",
        "The owner approves the connection for two sessions on one host: that host's scope with its first "
        "row, which carries sessions and is in no entry of the list. A new scope's manifest starts at the "
        "directory's counter.",
        worlds["a_new_key_from_the_service"], [(G, [NAMES_LIST])],
        [("add_scope", H, *keys[H]),
         ("put", H, conn, dict(agora("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), sessions=[SESSION_A, SESSION_B]))],
        "fresh", 1,
    )
    assert counters(worlds["for_two_sessions"]) == (3, {G: 1, P: 2, H: 3})
    commit(
        "a_session_ended",
        "Routine: one session ended, so its id leaves the row, built from the committed row with nothing "
        "else changed. The commit needs only the host scope's state with that row.",
        worlds["for_two_sessions"], [(H, [conn])],
        [("remove_sessions", H, conn, [SESSION_A])],
        "routine", 1,
    )
    commit(
        "a_new_key_with_its_sessions_row",
        "Routine: the connection's next version in its entry's scope and in its sessions row, which keeps "
        "exactly the sessions the committed row carries. Both committed rows are given.",
        worlds["a_session_ended"], [(G, [NAMES_LIST]), (P, [conn]), (H, [conn])],
        [("put", P, conn, agora("00112233445566778899aabbccddeeff")),
         ("put", H, conn, dict(agora("00112233445566778899aabbccddeeff"), sessions=[SESSION_B]))],
        "routine", 2,
    )
    commit(
        "looks_routine_and_is_not",
        "Looks like the commit before it, and asks the owner: the sessions row comes back with one more "
        "session than the committed row carries, which gives access.",
        worlds["a_new_key_with_its_sessions_row"], [(G, [NAMES_LIST]), (P, [conn]), (H, [conn])],
        [("put", P, conn, agora("ffeeddccbbaa99887766554433221100")),
         ("put", H, conn, dict(agora("ffeeddccbbaa99887766554433221100"), sessions=[SESSION_B, SESSION_A]))],
        "fresh", 2,
    )
    last = commit(
        "the_last_session_ended",
        "Routine: both sessions ended, so the row is deleted. The host's scope stays, with an empty "
        "manifest.",
        worlds["looks_routine_and_is_not"], [(H, [conn])],
        [("remove_sessions", H, conn, [SESSION_B, SESSION_A])],
        "routine", 0,
    )
    assert len(last["deleted_rows"]) == 1
    commit(
        "copy_to",
        "Copy To: the named value in a second scope is a separate credential, with its own row and its own "
        "entry in the list.",
        worlds["the_last_session_ended"], [(G, [NAMES_LIST]), (P, [])],
        [("names", list_2), ("put", P, fish, named_value("fa-key-group"))],
        "fresh", 2,
    )
    rekey = commit(
        "a_host_left_the_group",
        "A host left the group: the group's scope gets a new key at a new kid, each row sealed again at "
        "its version (the commit is given every row of the scope), and the key is to grant to the hosts "
        "that stay.",
        worlds["copy_to"], [(P, "all")],
        [("new_key", P, *next_group_key)],
        "fresh", 2,
    )
    before = {r["ref"]: parse_row(r["statement"])["version"] for r in worlds["copy_to"]["scopes"][P]["rows"].values()}
    assert {r["ref"]: r["version"] for r in rekey["rows"]} == before == {conn: 4, fish: 1}
    assert [(g["type"], g["kid"]) for g in rekey["grants"]] == [("scope", next_group_key[1])]
    removed = commit(
        "the_group_was_removed",
        "group_remove: the group's scope is deleted with its rows, and the list, written in the same "
        "commit, names neither any more.",
        worlds["a_host_left_the_group"], [(G, [NAMES_LIST])],
        [("delete_scope", P), ("names", list_3)],
        "fresh", 1,
    )
    assert len(removed["deleted_scopes"]) == 1 and not removed["grants"]
    commit(
        "a_value_deleted",
        "A named value deleted with its entry.",
        worlds["the_group_was_removed"], [(G, [NAMES_LIST])],
        [("delete", G, fish), ("names", list_4)],
        "fresh", 1,
    )
    assert counters(worlds["a_value_deleted"]) == (11, {G: 4, H: 7})
    router = "OpenRouter:work"
    router_entry = {"ref": router, "description": "Model calls for the team", "scopes": []}
    playground_entry = {"ref": "Agora:Playground", "description": "", "scopes": []}
    studio_entry = {"ref": "ElevenLabs:studio", "description": "Voices for the studio", "scopes": []}
    commit(
        "a_connection_ticked_as_a_whole",
        "Routine: the owner ticks a connection as a whole, so the list gains its entry with no scope and "
        "nothing else changes. The connection has no row anywhere: every host reads its name and "
        "description, and none can use it. Only the list's row, the global scope's manifest and the "
        "directory are signed.",
        worlds["a_value_deleted"], [(G, [NAMES_LIST])],
        [("names", listed([router_entry]))],
        "routine", 1,
    )
    commit(
        "ticked_and_an_entry_changed",
        "Looks like the commit before it, and asks the owner: besides the entry it adds with no scope, it "
        "changes the description of an entry the list held.",
        worlds["a_connection_ticked_as_a_whole"], [(G, [NAMES_LIST])],
        [("names", listed([dict(router_entry, description="Model calls"), playground_entry]))],
        "fresh", 1,
    )
    commit(
        "another_connection_ticked",
        "Routine: one more entry with no scope, added between the two the list held, which stay as they "
        "were and in their order.",
        worlds["ticked_and_an_entry_changed"], [(G, [NAMES_LIST])],
        [("names", listed([dict(router_entry, description="Model calls"), studio_entry, playground_entry]))],
        "routine", 1,
    )
    assert counters(worlds["another_connection_ticked"]) == (14, {G: 7, H: 7})

    def openrouter(base_url, api_key):
        return {"kind": "connection", "public": {"base_url": base_url}, "secret": {"api_key": api_key}}

    router_url = "https://openrouter.ai/api/v1"
    router_listed = listed(
        [dict(router_entry, description="Model calls", scopes=[G]), studio_entry, playground_entry]
    )
    commit(
        "a_connection_with_a_base_url",
        "The ticked connection gets its first row, in global, and its entry names that scope: a connection "
        "with a base_url, where its api_key is sent.",
        worlds["another_connection_ticked"], [(G, [NAMES_LIST])],
        [("names", router_listed), ("put", G, router, openrouter(router_url, "sk-or-v1-first"))],
        "fresh", 2,
    )
    commit(
        "only_the_secret_changed",
        "Routine: a new api_key for that connection, its base_url as committed. The commit is given the "
        "committed row, which the builder opens: the same public fields, sessions in neither.",
        worlds["a_connection_with_a_base_url"], [(G, [NAMES_LIST, router])],
        [("put", G, router, openrouter(router_url, "sk-or-v1-second"))],
        "routine", 1,
    )
    commit(
        "a_new_base_url",
        "Looks like the commit before it, and asks the owner: the api_key is the committed one and the "
        "base_url is another, so the key would be sent somewhere else. A public field that changes is no "
        "new key from the service.",
        worlds["only_the_secret_changed"], [(G, [NAMES_LIST, router])],
        [("put", G, router, openrouter("https://openrouter.example/api/v1", "sk-or-v1-second"))],
        "fresh", 1,
    )
    commit(
        "without_the_committed_row",
        "Looks routine, and asks the owner: a new api_key, the base_url as committed, but the commit "
        "wasn't given the committed row, so the builder can't see that only the secret changes.",
        worlds["a_new_base_url"], [(G, [NAMES_LIST])],
        [("put", G, router, openrouter("https://openrouter.example/api/v1", "sk-or-v1-third"))],
        "fresh", 1,
    )
    # A state the builder never leaves: the list names the connection in the
    # host's scope while that scope's row carries sessions.
    widened = another_writer(
        worlds["a_new_key_with_its_sessions_row"], NAMES_LIST,
        sealed_json(dict(listed([dict(conn_entry, scopes=[P, H]), fish_entry], [agora_default]), kind="names")),
        0x7F,
    )
    commit(
        "a_sessions_row_put_for_every_session",
        "Not on the history's state: on the state after `a_new_key_with_its_sessions_row`, another writer "
        "(each statement signed on its own, not this builder) put a list that names the connection in the "
        "host's scope too, where its row carries sessions. This commit looks like a new key from the "
        "service, the connection put in both scopes its entry names with no sessions, and asks the owner: "
        "the builder opens the host's committed row, sees its sessions, and the new row would be for "
        "every session, which gives access.",
        widened, [(G, [NAMES_LIST]), (P, [conn]), (H, [conn])],
        [("put", P, conn, agora("89abcdef0123456789abcdef01234567")),
         ("put", H, conn, agora("89abcdef0123456789abcdef01234567"))],
        "fresh", 2,
    )
    assert [c["name"] for c in cases if c["expect"]["confirmation"] == "routine"] == [
        "a_new_key_from_the_service", "a_session_ended", "a_new_key_with_its_sessions_row",
        "the_last_session_ended", "a_connection_ticked_as_a_whole", "another_connection_ticked",
        "only_the_secret_changed",
    ]

    # A new index key, on the account of `a_session_ended`: three scopes.
    new_index_keys = [(b"\x2a" * 32, "0a1b2c3d"), (b"\x2b" * 32, "1b2c3d4e")]
    three = worlds["a_session_ended"]
    assert {sc: sorted(r["ref"] for r in s["rows"].values()) for sc, s in three["scopes"].items()} == {
        G: [fish, NAMES_LIST], P: [conn], H: [conn]}

    def versions(world):
        return {(sc, r["ref"]): parse_row(r["statement"])["version"]
                for sc, s in world["scopes"].items() for r in s["rows"].values()}

    rotated = commit(
        "a_new_index_key",
        "Not on the history's state: on the state after `a_session_ended`, the index key is replaced, and "
        "nothing else. The commit is given the whole account, every scope with every stored row, and "
        "writes it again under the new names: each value and display name sealed again at its version "
        "under its scope's own key, every manifest at the new directory's counter (its scope_hmac never "
        "appeared before), and a directory at the new kid that lists only the new scope_hmacs. The old "
        "ones are deleted with their rows, and every key is to grant again, as a scope grant names its "
        "scope_hmac.",
        three, [(G, "all"), (P, "all"), (H, "all")],
        [("new_index_key", *new_index_keys[0])],
        "fresh", 4,
    )
    after = worlds["a_new_index_key"]
    assert counters(three)[0] == 4 and counters(after) == (5, {G: 5, P: 5, H: 5})
    assert versions(after) == versions(three)
    assert [(g["type"], g["kid"]) for g in rotated["grants"]][0] == ("index", new_index_keys[0][1])
    assert {(g["scope"], g["kid"]) for g in rotated["grants"][1:]} == {(sc, keys[sc][1]) for sc in (G, P, H)}
    assert len(rotated["deleted_scopes"]) == 3 and not rotated["deleted_rows"]
    # A removed host: its own scope goes, and the scopes it held a key of
    # get new keys, which change_calls_for names.
    old_host = ("host", "host-old")
    old_host_key = (b"\x19" * 32, "8192a3b4")
    next_global_key = (b"\x1a" * 32, "92a3b4c5")
    four = unrecorded(
        three, [(G, [NAMES_LIST])],
        [("add_scope", old_host, *old_host_key),
         ("put", old_host, conn, dict(agora("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), sessions=[SESSION_A]))],
        0x7D,
    )
    assert change_calls_for(list_view(["dev-1", "host-old"], []), list_view(["dev-1"], []), set(four["scopes"])) == {
        "index_key": True, "new_keys": [G], "deleted": [old_host]}
    removal = commit(
        "a_host_was_removed",
        "Not on the history's state: on the state after `a_session_ended` with the scope of a second host, "
        "host-old, and its one sessions row. That host was removed from the account, so in one commit its "
        "scope is deleted, `global`, whose key it held, gets a new key, and the index key is replaced: "
        "each row of `global` is sealed once, under its new key and its new name. The deleted scope is "
        "given with its row, as every scope is.",
        four, [(G, "all"), (P, "all"), (H, "all"), (old_host, "all")],
        [("new_index_key", *new_index_keys[1]), ("delete_scope", old_host), ("new_key", G, *next_global_key)],
        "fresh", 4,
    )
    after = worlds["a_host_was_removed"]
    assert counters(four)[0] == 5 and counters(after) == (6, {G: 6, P: 6, H: 6})
    assert {k: v for k, v in versions(four).items() if k[0] != old_host} == versions(after)
    assert {(g["scope"], g["kid"]) for g in removal["grants"]} == {
        (None, new_index_keys[1][1]), (G, next_global_key[1]), (P, keys[P][1]), (H, keys[H][1])}
    assert len(removal["deleted_scopes"]) == 4 and not removal["deleted_rows"]
    # What a host reads after each: the committed directory before it, and
    # the account after it.
    rotations = [{"name": name, "before": before, "after": worlds[name], "scope": G, "ref": fish, "value": "fa-key-1"}
                 for name, before in (("a_new_index_key", three), ("a_host_was_removed", four))]

    # The agent tools and an MCP server, on the history's state again.
    everywhere, on_host = [scope_json(G)], [scope_json(H)]
    tools_row = [(G, [TOOLS_LIST])]

    def entry(ident, on=True, scopes=everywhere, **words):
        return {"id": ident, "on": on, "scopes": scopes, **words}

    gh = entry("my-gh", name="GitHub command line", command="gh", text="For issues and pull requests, use gh.")
    merges = entry("my-merges", name="One agent merges", text="Only one agent merges pull requests.")
    own_files = "Show each file with atem serv files."
    commit(
        "built_in_tools_ticked",
        "Not on the history's state: on the state after `without_the_committed_row`, which holds no agent "
        "tools. Routine: their first row, with built-in entries only, none with words of its own: the phone "
        "control ticked for one host, the review rule not ticked. The commit needs only the global scope's "
        "state.",
        worlds["without_the_committed_row"], [(G, [])],
        [("tools", agent_tools([entry("dialf", scopes=on_host)], [entry("review", on=False)]))],
        "routine", 1,
    )
    commit(
        "an_agent_tool_and_a_rule_added",
        "Asks the owner: a tool and a rule of their own, words that every agent follows from then on.",
        worlds["built_in_tools_ticked"], tools_row,
        [("tools", agent_tools([entry("dialf", scopes=on_host), gh], [entry("review", on=False), merges]))],
        "fresh", 1,
    )
    commit(
        "agent_tools_ticked_moved_and_removed",
        "Routine: the tool comes first and is for one host, the rule isn't ticked, one built-in entry is "
        "added and another removed. No word changes.",
        worlds["an_agent_tool_and_a_rule_added"], tools_row,
        [("tools", agent_tools([dict(gh, scopes=on_host), entry("files", on=False), entry("dialf")],
                               [dict(merges, on=False)]))],
        "routine", 1,
    )
    commit(
        "a_built_in_tools_text_changed",
        "Looks like a tick, and asks the owner: the built-in entry gets words of the owner's.",
        worlds["agent_tools_ticked_moved_and_removed"], tools_row,
        [("tools", agent_tools([dict(gh, scopes=on_host), entry("files", text=own_files), entry("dialf")],
                               [dict(merges, on=False)]))],
        "fresh", 1,
    )
    commit(
        "an_agent_tools_command_changed",
        "Looks like a tick, and asks the owner: the tool is another program. The built-in entry keeps the "
        "words it has.",
        worlds["a_built_in_tools_text_changed"], tools_row,
        [("tools", agent_tools([dict(gh, command="gh2"), entry("files", text=own_files), entry("dialf")],
                               [dict(merges, on=False)]))],
        "fresh", 1,
    )
    commit(
        "a_built_in_tools_text_put_back",
        "Routine: the built-in entry's own words go, so agents read the original ones again, and the "
        "owner's tool is removed.",
        worlds["an_agent_tools_command_changed"], tools_row,
        [("tools", agent_tools([entry("files"), entry("dialf")], [dict(merges, on=False)]))],
        "routine", 1,
    )
    commit(
        "agent_tools_and_a_connection_ticked",
        "Asks the owner: a tick of the agent tools and a connection ticked as a whole, each routine alone. A "
        "commit with no confirmation writes only the agent tools.",
        worlds["a_built_in_tools_text_put_back"], [(G, [NAMES_LIST, TOOLS_LIST])],
        [("tools", agent_tools([entry("files"), entry("dialf", on=False)], [])),
         ("names", listed([dict(router_entry, description="Model calls", scopes=[G]), studio_entry, playground_entry,
                           {"ref": "Agora:Live", "description": "", "scopes": []}]))],
        "fresh", 2,
    )
    copilot, files_db = "MCP:GitHub Copilot", "MCP:files-db"
    base = [dict(router_entry, description="Model calls", scopes=[G]), studio_entry]

    def server(off=False, url="https://api.example.com/mcp/", key="t-1"):
        return {"kind": "connection", "public": {"url": url, **({"off": "1"} if off else {})},
                "secret": {"headers": '{"Authorization":"Bearer ' + key + '"}'}}

    def program(off=False):
        return {"kind": "connection", "public": {"command": "files-db", **({"off": "1"} if off else {})}, "secret": {}}

    commit(
        "two_mcp_servers_added",
        "Two MCP servers, one in global and a host's scope, one in global.",
        worlds["agent_tools_and_a_connection_ticked"], [(G, [NAMES_LIST]), (H, [])],
        [("names", listed(base + [{"ref": copilot, "description": "Issues", "scopes": [G, H]},
                                  {"ref": files_db, "description": "", "scopes": [G]}])),
         ("put", G, copilot, server()), ("put", H, copilot, server()), ("put", G, files_db, program())],
        "fresh", 4,
    )
    both = [(G, [NAMES_LIST, copilot]), (H, [copilot])]
    commit(
        "an_mcp_server_off",
        "Routine: the owner takes the tick from an MCP server, so `off` comes into its rows, one in each scope "
        "its entry names, and nothing else changes. Both committed rows are given.",
        worlds["two_mcp_servers_added"], both,
        [("put", G, copilot, server(off=True)), ("put", H, copilot, server(off=True))],
        "routine", 2,
    )
    commit(
        "an_mcp_server_on_at_another_address",
        "Looks like a tick, and asks the owner: `off` goes and the address is another, so the key would be "
        "sent somewhere else.",
        worlds["an_mcp_server_off"], both,
        [("put", G, copilot, server(url="https://mcp.example/")),
         ("put", H, copilot, server(url="https://mcp.example/"))],
        "fresh", 2,
    )
    commit(
        "an_mcp_server_off_with_another_key",
        "Looks like a tick, and asks the owner: with `off` the secret changes too.",
        worlds["an_mcp_server_on_at_another_address"], both,
        [("put", G, copilot, server(off=True, url="https://mcp.example/", key="t-2")),
         ("put", H, copilot, server(off=True, url="https://mcp.example/", key="t-2"))],
        "fresh", 2,
    )
    commit(
        "an_mcp_server_on_without_a_committed_row",
        "Looks routine, and asks the owner: only `off` goes, but the commit wasn't given the host scope's "
        "committed row, so the builder can't see that nothing else changes.",
        worlds["an_mcp_server_off_with_another_key"], [(G, [NAMES_LIST, copilot]), (H, [])],
        [("put", G, copilot, server(url="https://mcp.example/", key="t-2")),
         ("put", H, copilot, server(url="https://mcp.example/", key="t-2"))],
        "fresh", 2,
    )
    commit(
        "two_mcp_servers_off",
        "Asks the owner: two servers lose their tick in one commit. Each is routine in a commit of its own.",
        worlds["an_mcp_server_on_without_a_committed_row"],
        [(G, [NAMES_LIST, copilot, files_db]), (H, [copilot])],
        [("put", G, copilot, server(off=True, url="https://mcp.example/", key="t-2")),
         ("put", H, copilot, server(off=True, url="https://mcp.example/", key="t-2")),
         ("put", G, files_db, program(off=True))],
        "fresh", 3,
    )
    commit(
        "an_mcp_servers_other_headers",
        "Looks like a new key from the service, and asks the owner: only the headers' key changes, and the owner "
        "types an MCP server's secret.",
        worlds["two_mcp_servers_off"], both,
        [("put", G, copilot, server(off=True, url="https://mcp.example/", key="t-3")),
         ("put", H, copilot, server(off=True, url="https://mcp.example/", key="t-3"))],
        "fresh", 2,
    )
    with_query = server(off=True, url="https://mcp.example/", key="t-3")
    with_query["secret"]["query"] = "key=k-1"
    commit(
        "an_mcp_server_with_a_query_added",
        "As the case before, with a query the server didn't have.",
        worlds["an_mcp_servers_other_headers"], both,
        [("put", G, copilot, with_query), ("put", H, copilot, with_query)],
        "fresh", 2,
    )
    preloaded = program(off=True)
    preloaded["secret"]["env"] = '{"LD_PRELOAD":"/tmp/other.so"}'
    commit(
        "an_mcp_servers_program_with_a_variable_added",
        "As the case before, for a server the host starts that had no secret: a variable can change what the "
        "program runs.",
        worlds["an_mcp_server_with_a_query_added"], [(G, [NAMES_LIST, files_db])],
        [("put", G, files_db, preloaded)],
        "fresh", 1,
    )
    assert [c["name"] for c in cases[21:] if c["expect"]["confirmation"] == "routine"] == [
        "built_in_tools_ticked", "agent_tools_ticked_moved_and_removed", "a_built_in_tools_text_put_back",
        "an_mcp_server_off",
    ]

    # ------------------------------------------------------- the refusals
    refused = []

    def refuse(name, about, world, given, changes, cls, reason, signer=SIGNER, stale=None, key=None,
               named=None, twice=None):
        """A commit the builder refuses. `stale`: {scope: an earlier world},
        that scope's state taken from there. `key`: {scope: (key, kid)},
        that scope's key given so. `named`: {scope: another scope}, that
        scope's state given as the other scope's (`manifest_of` then says
        whose manifest it is). `twice`: a scope whose first stored row is
        given twice."""
        nonces = [bytes([0x80 + len(refused)]) * 23 + bytes([i]) for i in range(8)]
        pinned_by = None
        states, vector = case_vector(name, about, world, [], changes, nonces, signer)
        for scope, refs in given:
            source = (stale or {}).get(scope, world)
            s = state_of(source, scope, refs)
            if key and scope in key:
                s["key"], s["kid"] = key[scope]
            if twice == scope:
                s["rows"] = s["rows"] + s["rows"][:1]
            if named and scope in named:
                s["scope"] = named[scope]
            states.append(s)
            entry = {"scope": scope_json(s["scope"]), "key": s["key"].hex(), "kid": s["kid"],
                     "manifest": hexed(s["manifest"]),
                     "rows": [dict(hexed(r), value_c1=r["value_c1"], name_c1=r["name_c1"]) for r in s["rows"]]}
            if s["scope"] != scope:
                entry["manifest_of"] = scope_json(scope)
            if source is not world:
                entry["pinned_by"] = hexed(source["directory"])
            vector["scopes"].append(entry)
        try:
            commit_model(members, ACCOUNT, signer, index, world["directory"], states, changes, nonces)
        except Refused as r:
            assert (r.cls, r.reason) == (cls, reason), (name, r.cls, r.reason)
        else:
            raise AssertionError(f"{name}: not refused")
        vector.update({"class": cls, "reason": reason})
        refused.append(vector)

    w1, w2 = worlds["first"], worlds["a_new_key_from_the_service"]
    w3, w4 = worlds["for_two_sessions"], worlds["a_session_ended"]
    w8 = worlds["copy_to"]
    names_row = [(G, [NAMES_LIST])]
    refuse(
        "a_named_value_in_a_second_scope",
        "A named value in two scopes without Copy To's separate entry: the list names it in global only.",
        w1, names_row + [(P, [])], [("put", P, fish, named_value("fa-key-group"))],
        "malformed", "the list of names doesn't name a row the commit puts",
    )
    two_scopes = listed([dict(conn_entry, scopes=[P, R])])
    refuse(
        "a_connections_rows_differ",
        "A connection in two scopes whose rows differ.",
        empty_world(), [],
        [("add_scope", G, *keys[G]), ("add_scope", P, *keys[P]), ("add_scope", R, *keys[R]),
         ("names", two_scopes), ("put", P, conn, agora(CERTIFICATE)),
         ("put", R, conn, agora("0f1e2d3c4b5a69788796a5b4c3d2e1f0"))],
        "malformed",
        "a connection's rows are written together, one in each scope of its entries, with the same content",
    )
    refuse(
        "a_connection_in_one_of_its_scopes",
        "A connection's new version in only one of the scopes its entry names.",
        w1, names_row + [(P, [])],
        [("names", listed([dict(conn_entry, scopes=[P, G]), fish_entry], [agora_default])),
         ("put", G, conn, agora(CERTIFICATE))],
        "malformed",
        "a connection's rows are written together, one in each scope of its entries, with the same content",
    )
    refuse(
        "the_list_names_a_row_not_written",
        "A list that gains an entry whose row the commit doesn't write.",
        w1, names_row, [("names", list_2)],
        "malformed", "the list of names names a row the commit doesn't write",
    )
    refuse(
        "the_list_drops_a_row_not_deleted",
        "A list that drops an entry whose row the commit doesn't delete.",
        w1, names_row, [("names", listed([conn_entry], [agora_default]))],
        "malformed", "the list of names drops a row the commit doesn't delete",
    )
    refuse(
        "the_list_still_names_a_deleted_row",
        "A row deleted while the list goes on naming it.",
        w1, names_row, [("delete", G, fish)],
        "malformed", "the list of names still names a row the commit deletes",
    )
    refuse(
        "the_list_still_names_a_deleted_scope",
        "A scope deleted while the list goes on naming it.",
        w1, names_row, [("delete_scope", P)],
        "malformed", "the list of names still names a scope the commit deletes",
    )
    refuse(
        "a_reference_spelled_otherwise",
        "A row put under another spelling than its entry's: the display name a row seals is its entry's ref.",
        w1, names_row + [(P, [])], [("put", P, "agora:Astation dev", agora(CERTIFICATE))],
        "malformed", "a row's reference is spelled as its entry in the list of names",
    )
    refuse(
        "a_sessions_row_in_the_list",
        "A row with sessions in a scope the list names for it.",
        empty_world(), [],
        [("add_scope", G, *keys[G]), ("add_scope", H, *keys[H]),
         ("names", listed([{"ref": "HOST_KEY", "description": "", "scopes": [H]}])),
         ("put", H, "HOST_KEY", dict(named_value("k"), sessions=[SESSION_A]))],
        "malformed", "the list of names names a row the commit puts with sessions",
    )
    refuse(
        "sessions_outside_a_host_scope",
        "A row with sessions in a group's scope.",
        w1, names_row + [(P, [])],
        [("put", P, conn, dict(agora(CERTIFICATE), sessions=[SESSION_A]))],
        "malformed", "only a row in a host scope carries sessions",
    )
    refuse(
        "a_kind_that_is_not_its_references",
        "A named value under a connection's reference.",
        w1, names_row + [(P, [])], [("put", P, conn, named_value("x"))],
        "malformed", "the sealed value's kind isn't its reference's",
    )
    refuse(
        "the_list_put_as_a_row",
        "The list of names put as a row: it is its own change.",
        w1, names_row, [("put", G, NAMES_LIST, dict(list_1, kind="names"))],
        "malformed", "the list of names is changed as the list",
    )
    refuse(
        "nothing_changed", "A commit with no change.", w1, [], [],
        "malformed", "a commit changes something",
    )
    refuse(
        "a_row_changed_twice", "One row put twice.",
        w1, names_row + [(P, [])],
        [("put", P, conn, agora(CERTIFICATE)), ("put", P, conn, agora(CERTIFICATE))],
        "malformed", "a row is changed once in a commit",
    )
    refuse(
        "a_row_that_is_not_there", "A delete of a row its manifest doesn't list.",
        w1, names_row + [(P, [])], [("delete", P, fish)],
        "not_listed", "the name isn't in its manifest",
    )
    refuse(
        "a_scope_without_its_state",
        "A row put in a scope whose state the commit wasn't given.",
        w1, names_row, [("put", P, conn, agora(CERTIFICATE))],
        "malformed", "the commit lacks the state of a scope it changes",
    )
    refuse(
        "without_the_global_scope",
        "A row put with no state of the global scope: the builder can't read the list of names.",
        w1, [(P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "malformed", "the commit lacks the state of the global scope, which holds the list of names",
    )
    refuse(
        "without_the_lists_row",
        "A row put with the global scope's state and not the stored row of the list.",
        w1, [(G, []), (P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "malformed", "the commit lacks the stored row of the list of names",
    )
    refuse(
        "a_stale_manifest",
        "A scope's manifest that an earlier directory pinned, not the current one.",
        w2, names_row + [(P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "mismatch", "a scope's manifest isn't the directory's pin", stale={P: w1},
    )
    refuse(
        "a_key_at_another_kid",
        "A scope's key that isn't at its manifest's kid.",
        w1, names_row + [(P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "mismatch", "a scope's key isn't at its manifest's kid", key={P: next_group_key},
    )
    refuse(
        "a_scope_added_twice", "A scope the directory already holds, added.",
        w1, [], [("add_scope", P, *next_group_key)],
        "mismatch", "the directory already holds a scope the commit adds",
    )
    refuse(
        "a_scope_that_is_not_there", "A scope the directory doesn't hold, deleted.",
        w1, names_row, [("delete_scope", R)],
        "mismatch", "the directory doesn't hold a scope the commit deletes",
    )
    refuse(
        "a_new_key_at_a_used_kid",
        "A scope's new key at a kid the directory already pins.",
        w8, [(P, "all")], [("new_key", P, b"\x19" * 32, keys[G][1])],
        "malformed", "a scope key's kid is used once in the account",
    )
    refuse(
        "a_new_key_without_every_row",
        "A scope's new key, the commit given only one of its two rows.",
        w8, [(P, [conn])], [("new_key", P, *next_group_key)],
        "malformed", "a new key seals every row of its scope again: the commit lacks one",
    )
    refuse(
        "sessions_removed_outside_a_host_scope",
        "Sessions taken from a row in a group's scope: only a host's scope holds a row for some sessions.",
        w3, [(P, [conn])], [("remove_sessions", P, conn, [SESSION_A])],
        "malformed", "only a row in a host scope carries sessions",
    )
    # A row in the host's scope that is for every session.
    host_value = unrecorded(
        w3, [(G, [NAMES_LIST]), (H, [])],
        [("names", listed([conn_entry, fish_entry, {"ref": "HOST_KEY", "description": "", "scopes": [H]}],
                          [agora_default])),
         ("put", H, "HOST_KEY", named_value("k"))],
        0x7E,
    )
    refuse(
        "sessions_removed_from_a_row_with_none",
        "Sessions taken from a row in a host's scope that carries none: it is for every session.",
        host_value, [(H, ["HOST_KEY"])], [("remove_sessions", H, "HOST_KEY", [SESSION_A])],
        "mismatch", "the row carries no sessions",
    )
    refuse(
        "sessions_the_row_does_not_carry",
        "Sessions taken from a row that carries none of them.",
        w4, [(H, [conn])], [("remove_sessions", H, conn, [SESSION_A])],
        "mismatch", "the row carries none of those sessions",
    )
    refuse(
        "sessions_removed_without_the_row",
        "Sessions taken from a row the commit wasn't given.",
        w3, [(H, [])], [("remove_sessions", H, conn, [SESSION_A])],
        "malformed", "the commit lacks a stored row it needs",
    )
    refuse(
        "a_signer_that_is_no_manager",
        "A commit by a member that doesn't hold manage.",
        w1, names_row + [(P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "signer_not_manager", "the signer isn't a current member holding manage", signer="viewer-1",
    )
    refuse(
        "an_ed25519_manager",
        "A commit by a manager whose auth_key isn't P-256.",
        w1, names_row + [(P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "signer_not_p256", "the signer's auth_key isn't P-256", signer="mgr-ed",
    )
    refuse(
        "a_row_for_a_connection_with_no_scope",
        "A row put for a connection whose entry has no scope: it has no row anywhere until its entry "
        "names the scope.",
        worlds["a_connection_ticked_as_a_whole"], names_row + [(H, [])],
        [("put", H, router, {"kind": "connection", "public": {"base_url": "https://openrouter.ai/api/v1"},
                             "secret": {"api_key": "sk-or-v1-test"}})],
        "malformed", "the list of names doesn't name a row the commit puts",
    )
    refuse(
        "an_index_key_at_another_kid",
        "A directory at another index kid than the index key the commit is given: the index key was "
        "replaced, and the app holds the one before.",
        {"directory": signed(directory_statement(ACCOUNT, SIGNER, 1, "5e6f7081", [])), "scopes": {}}, [],
        [("add_scope", G, *keys[G])],
        "mismatch", "the index key's kid isn't the directory's",
    )
    refuse(
        "a_manifest_of_another_scope",
        "The group's manifest given as the state of a repo's scope: under the index key it is the "
        "group's.",
        w1, names_row + [(P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "mismatch", "a scope's manifest isn't that scope's under the index key", named={P: R},
    )
    refuse(
        "a_stored_row_given_twice",
        "A scope's state with one stored row in it twice.",
        w1, names_row + [(P, [conn])], [("put", P, conn, agora(CERTIFICATE))],
        "malformed", "a stored row is given once", twice=P,
    )
    refuse(
        "a_scopes_state_given_twice",
        "One scope's state given twice.",
        w1, names_row + [(P, []), (P, [])], [("put", P, conn, agora(CERTIFICATE))],
        "malformed", "a scope's state is given once",
    )
    refuse(
        "a_scope_deleted_and_given_a_new_key",
        "One scope deleted and given a new key in one commit.",
        w1, names_row + [(P, "all")], [("delete_scope", P), ("new_key", P, *next_group_key)],
        "malformed", "a scope is added, deleted or given a new key once",
    )
    refuse(
        "a_row_put_in_a_deleted_scope",
        "A row put in a scope the same commit deletes.",
        w1, names_row, [("delete_scope", P), ("put", P, conn, agora(CERTIFICATE))],
        "malformed", "a deleted scope takes no other change",
    )
    # A directory at the last counter: nothing is signed above 2^62.
    at_cap = directory_statement(ACCOUNT, SIGNER, COUNTER_MAX, INDEX_KID, [])
    refuse(
        "a_counter_above_its_cap",
        "A commit on a directory whose counter is 2^62.",
        {"directory": signed(at_cap), "scopes": {}}, [], [("add_scope", G, *keys[G])],
        "counter_refused", "counter is above 2^62",
    )
    whole = [(G, "all"), (P, "all"), (H, "all")]
    refuse(
        "a_new_index_key_beside_another_change",
        "A new index key and a row put in one commit: beside it only scopes are deleted or given new keys.",
        w4, whole, [("new_index_key", *new_index_keys[0]), ("put", P, conn, agora(CERTIFICATE))],
        "malformed", "beside a new index key a commit only deletes scopes and gives scopes new keys",
    )
    refuse(
        "a_new_index_key_at_a_used_kid",
        "A new index key at the kid of the one it replaces.",
        w4, whole, [("new_index_key", new_index_keys[0][0], INDEX_KID)],
        "mismatch", "the new index key's kid was used before",
    )
    refuse(
        "a_new_index_key_without_a_scope",
        "A new index key, the commit not given the group's scope: its rows would be lost.",
        w4, [(G, "all"), (H, "all")], [("new_index_key", *new_index_keys[0])],
        "mismatch",
        f"a new index key renames every scope: the commit lacks {scope_hmac(INDEX_KEY, *P).hex()}",
    )
    refuse(
        "a_new_index_key_without_a_row",
        "A new index key, the commit given the group's scope without its one row.",
        w4, [(G, "all"), (P, []), (H, "all")], [("new_index_key", *new_index_keys[0])],
        "mismatch",
        f"a new index key renames every row: the commit lacks "
        f"{name_hmac(INDEX_KEY, scope_hmac(INDEX_KEY, *P), conn).hex()} of the scope {scope_hmac(INDEX_KEY, *P).hex()}",
    )

    ticked, added = worlds["built_in_tools_ticked"], worlds["an_agent_tool_and_a_rule_added"]
    tick = ("tools", agent_tools([entry("dialf")], []))
    refuse(
        "the_agent_tools_put_as_a_row",
        "The agent tools put as a row: they are their own change.",
        ticked, [(G, [NAMES_LIST, TOOLS_LIST])], [("put", G, TOOLS_LIST, dict(tick[1], kind="tools"))],
        "malformed", "the agent tools are changed as a whole",
    )
    refuse(
        "the_agent_tools_deleted_as_a_row", "The agent tools deleted as a row, in another ASCII case.",
        ticked, [(G, [NAMES_LIST, TOOLS_LIST])], [("delete", G, "Atem.Tools")],
        "malformed", "the agent tools are changed as a whole",
    )
    refuse(
        "the_agent_tools_without_the_global_scope", "The agent tools changed, the global scope's state not given.",
        ticked, [], [tick],
        "malformed", "the commit lacks the state of a scope it changes",
    )
    refuse(
        "the_agent_tools_without_their_committed_row",
        "The agent tools changed, their committed row not given: the builder can't see what it writes over.",
        added, [(G, [])], [tick],
        "malformed", "the commit lacks the stored row of the agent tools",
    )
    refuse(
        "agent_tools_over_a_row_that_does_not_read",
        "The committed agent tools have an entry this core doesn't know: nothing is written over them.",
        another_writer(
            ticked, TOOLS_LIST,
            '{"v":1,"kind":"tools","tools":[{"id":"later","on":true,"scopes":[{"scope":"global"}]}],"rules":[]}',
            0x7E),
        tools_row, [tick],
        "mismatch", TOOLS_REASONS["unknown_id"],
    )
    refuse(
        "agent_tools_over_the_limit", "Agent tools whose texts that are on are over 8,192 bytes together.",
        ticked, tools_row,
        [("tools", agent_tools([], [entry(f"my-{i}", name="Rule", text="r" * 1000) for i in range(9)]))],
        "malformed", TOOLS_REASONS["total"],
    )

    # ------------------------------------------------------------ the size
    # The account's first commit: a host's scope with rows of the largest
    # value, the last one's length bringing the commit to the bound.
    largest = 1 + MAX_SEALED - len(sealed_json(dict(named_value("x"), sessions=[SESSION_A])))

    def size_commit(rows, last):
        """The commit's size, and the refusal's reason or None."""
        changes = [("add_scope", H, *keys[H])]
        for i in range(rows):
            value = "x" * (last if i == rows - 1 else largest)
            changes.append(("put", H, f"LARGE_{i:03}", dict(named_value(value), sessions=[SESSION_A])))
        nonces = [bytes([0x3F]) * 22 + i.to_bytes(2, "big") for i in range(2 * rows)]
        try:
            return commit_model(members, ACCOUNT, SIGNER, index, None, [], changes, nonces)["size"], None
        except Refused as r:
            assert r.cls == "too_large"
            return int(r.reason.split()[-2]), r.reason

    (one, _), (two, _) = size_commit(1, largest), size_commit(2, largest)
    rows = (MAX_COMMIT_SIZE - one) // (two - one) + 2
    # Each 3 bytes of a value are 4 characters of its c1. text.
    last = largest - (size_commit(rows, largest)[0] - MAX_COMMIT_SIZE) // 4 * 3
    under, over = size_commit(rows, last), size_commit(rows, last + 3)
    assert (under, over[0]) == ((MAX_COMMIT_SIZE, None), MAX_COMMIT_SIZE + 4)
    size = {
        "about": (
            "The most a commit puts into the Station's request, `max` bytes: an account's first commit adds "
            "`scope` with `key` and puts `rows` named values for `session` in it, LARGE_000, LARGE_001 and so "
            "on, each `largest` letters x long (its sealed value is 65,536 bytes) but the last, which is "
            "`last` long. `size` is the count of the commit taken; the other is refused."
        ),
        "max": MAX_COMMIT_SIZE,
        "scope": scope_json(H), "key": keys[H][0].hex(), "kid": keys[H][1], "session": SESSION_A,
        "rows": rows, "largest": largest,
        "cases": [
            {"last": last, "size": under[0]},
            {"last": last + 3, "class": "too_large", "reason": over[1]},
        ],
    }

    # --------------------------------------------------------- the grants
    device_pub = x25519_public(DEVICE_SECRET)
    grant_keys = {None: index, G: keys[G], P: keys[P], H: keys[H]}
    # The first commit's keys, and the host scope's key, which goes to that
    # host only.
    assert cases[2]["name"] == "for_two_sessions" and [g["scope"] for g in host_scope["grants"]] == [H]
    to_grant = [(0, i, g) for i, g in enumerate(first["grants"])] + [(2, 0, host_scope["grants"][0])]
    grants = []
    for n, (case, i, g) in enumerate(to_grant):
        key, kid = grant_keys[g["scope"]]
        ikm_e = bytes([0xE8 + n]) * 32
        encapped, ciphertext, statement = grant_model(
            members, ACCOUNT, SIGNER, g, key, kid, DEVICE_ID, device_pub, ikm_e
        )
        assert hpke_open(DEVICE_SECRET, encapped, ciphertext,
                         grant_info(ACCOUNT, g["type"], DEVICE_ID, device_pub, kid, g["scope_hmac"] or b"")) == key
        verify_statement(members, "grant", statement, sign(statement),
                         {"account": ACCOUNT, "device_id": DEVICE_ID, "device_pub": device_pub})
        grants.append({
            "grant": cases[case]["expect"]["grants"][i], "key": key.hex(), "kid": kid,
            "device_id": DEVICE_ID, "device_pub": device_pub.hex(), "ikm_e": ikm_e.hex(),
            "encapped_key": encapped.hex(), "ciphertext": ciphertext.hex(),
            "statement": statement.hex(), "signature": sign(statement).hex(),
        })
    grants_refused = []
    at = next(i for i, g in enumerate(first["grants"]) if g["scope"] == G)
    global_grant = (first["grants"][at], cases[0]["expect"]["grants"][at])
    # The key of another host's scope: the device list holds one current
    # host, so the scope is a second host's and the device the first.
    other_host = ("host", "dev-2")
    other_host_grant = {"type": "scope", "scope": other_host, "scope_hmac": scope_hmac(INDEX_KEY, *other_host),
                        "kid": keys[H][1], "dir_counter": host_scope["grants"][0]["dir_counter"]}
    other_host_json = dict(other_host_grant, scope=scope_json(other_host),
                           scope_hmac=other_host_grant["scope_hmac"].hex())
    for about, (g, g_json), key, kid, device_id, reason in [
        ("A key that isn't at the grant's kid.", global_grant, keys[P][0], keys[P][1], DEVICE_ID,
         "the key isn't at the grant's kid"),
        ("A host the list removed: a removed host gets no grant.", global_grant, keys[G][0], keys[G][1],
         "host-old", "the device isn't a current host of the device list"),
        ("A device the list never held.", global_grant, keys[G][0], keys[G][1], "host-new",
         "the device isn't a current host of the device list"),
        ("The key of host dev-2's scope, for dev-1: a host scope's key goes to that host only.",
         (other_host_grant, other_host_json), keys[H][0], keys[H][1], DEVICE_ID,
         "a host scope's key is granted only to that host"),
    ]:
        try:
            grant_model(members, ACCOUNT, SIGNER, g, key, kid, device_id, device_pub, b"\xef" * 32)
        except Refused as r:
            assert (r.cls, r.reason) == ("mismatch", reason)
        else:
            raise AssertionError(about)
        grants_refused.append({
            "about": about, "grant": g_json, "key": key.hex(), "kid": kid,
            "device_id": device_id, "device_pub": device_pub.hex(), "class": "mismatch", "reason": reason,
        })

    # A key a committed directory pins, for a host that lacks it.
    d8 = parse_directory(w8["directory"]["statement"])
    held = {"directory": hexed(w8["directory"]), "keys": [
        {"scope": None, "expect": {"type": "index", "scope": None, "scope_hmac": None, "kid": INDEX_KID,
                                    "dir_counter": d8["counter"]}},
    ]}
    for sc in (G, P, H):
        sh = scope_hmac(INDEX_KEY, *sc)
        held["keys"].append({"scope": scope_json(sc), "expect": {
            "type": "scope", "scope": scope_json(sc), "scope_hmac": sh.hex(), "kid": d8["entries"][sh][2],
            "dir_counter": d8["counter"]}})
    assert scope_hmac(INDEX_KEY, *R) not in d8["entries"]
    held["keys"].append({"scope": scope_json(R), "class": "mismatch",
                         "reason": "the directory doesn't hold the scope"})

    return rotations, {
        "about": (
            "A manager's commits, built by the core's commit builder: `cases` is one history from an account "
            "with no directory, each case on the state the one before left, but those whose `about` begins with "
            "the state they are on. A case gives the builder the "
            "current `directory`, the `scopes` it touches (each with its key, its manifest as that directory "
            "pins it and the stored rows the commit needs: every row of a scope that gets a new key, "
            "every scope with every row for a new index key, the row "
            "of the list of names for a commit that puts or deletes a row, deletes a scope or changes the "
            "list, the row of the agent tools for a commit that changes them, a row whose sessions it "
            "changes, a connection's committed row for its new version to be routine) and the `changes`; `nonces` are taken two per sealed row, "
            "the value's then the display name's, rows by scope_hmac then name_hmac (those the commit "
            "writes). `expect` is the whole "
            "commit: the confirmation to ask (routine: none), the rows, each touched manifest once and the "
            "directory with their statements and signatures, what is deleted, the keys to grant, and `size`, "
            "what the commit puts into the Station's request, in bytes (its bound is the section `size`). "
            "`refused` cases give a class and a reason; a scope there whose manifest another directory pins "
            "carries it as `pinned_by`, and one given under another scope's name says whose manifest it is "
            "as `manifest_of`. `grants` seal the first commit's keys and the host scope's key of "
            "`for_two_sessions` to dev-1 (DeriveKeyPair(ikm_e)); `grants_refused` are grants the core "
            "refuses; `held` names keys the directory after `copy_to` pins."
        ),
        "index": {"key": INDEX_KEY.hex(), "kid": INDEX_KID},
        "cases": cases,
        "refused": refused,
        "size": size,
        "grants": grants,
        "grants_refused": grants_refused,
        "held": held,
    }


def build_holders():
    """credentials.md "Scopes and keys": who holds which key, and what a
    change of the list calls for."""
    P1, P2 = GROUP_ID, OTHER_GROUP_ID
    other_repo = "github.com/agora-build/atem"
    every = [("global", None), ("host", "host-a"), ("host", "host-b"), ("group", P1), ("group", P2),
             ("repo", REPO_KEY), ("repo", other_repo)]

    def group(pid, hosts, repos):
        return {"group_id": pid, "hosts": hosts, "repos": repos}

    def view_json(hosts, groups):
        return {"hosts": hosts, "groups": groups}

    base = (["host-a", "host-b", "host-c"],
            [group(P1, ["host-a", "host-b"], [REPO_KEY]), group(P2, ["host-b"], [REPO_KEY, other_repo])])

    invalid = []
    for hosts, groups, reason in [
        (["host-a", "host-a"], [], "a current host's id is by the id rule, there once"),
        (["host a"], [], "a current host's id is by the id rule, there once"),
        ([""], [], "a current host's id is by the id rule, there once"),
        (["host-a"], [group(P1, ["host-b"], [])], "a group's hosts are current hosts, each once"),
        (["host-a"], [group(P1, ["host-a", "host-a"], [])], "a group's hosts are current hosts, each once"),
        (["host-a"], [group(P1, [], ["GitHub.com/Agora-Build/DialF"])],
         "a group's repos are repo keys, each once"),
        (["host-a"], [group(P1, [], ["local:scratch"])], "a group's repos are repo keys, each once"),
        (["host-a"], [group(P1, [], [REPO_KEY, REPO_KEY])], "a group's repos are repo keys, each once"),
        (["host-a"], [group("group-1", [], [])], "a live group's id is a lowercase UUID v4, there once"),
        (["host-a"], [group(P1, [], []), group(P1, ["host-a"], [])],
         "a live group's id is a lowercase UUID v4, there once"),
    ]:
        try:
            list_view(hosts, groups)
        except Refused as r:
            assert (r.cls, r.reason) == ("malformed", reason), (hosts, groups, r.reason)
        else:
            raise AssertionError((hosts, groups))
        invalid.append(dict(view_json(hosts, groups), reason=reason))

    called = []
    for about, (hosts, groups), scopes in [
        ("Every scope the views name is in the directory: host-a holds global, its own scope, its group's "
         "and that group's repo; host-b is in both groups; host-c, in no group, holds global alone "
         "(the directory has no scope of its own for it).", base, every),
        ("Only the scopes the directory holds are granted.", base, [("global", None), ("repo", other_repo)]),
        ("No group: every current host holds global and its own scope.", (["host-a", "host-b"], []), every),
        ("No host: no grant.", ([], [group(P1, [], [REPO_KEY])]), every),
    ]:
        called.append({
            "about": about, "view": view_json(hosts, groups), "scopes": [scope_json(sc) for sc in scopes],
            "expect": [
                {"host_id": k["host_id"], "scopes": [scope_json(sc) for sc in k["scopes"]]}
                for k in keys_called_for(list_view(hosts, groups), scopes)
            ],
        })
    assert [len(k["scopes"]) for k in called[0]["expect"]] == [4, 6, 1]

    two = ["host-a", "host-b"]
    before = (two, [group(P1, ["host-a", "host-b"], [REPO_KEY]), group(P2, ["host-b"], [REPO_KEY, other_repo])])
    changes = []
    for name, about, start, after, expect in [
        ("a_host_leaves_a_group",
         "host-b leaves the first group: the group's scope gets a new key. The repo doesn't: host-b still "
         "reaches it through the second group.",
         before, (two, [group(P1, ["host-a"], [REPO_KEY]), group(P2, ["host-b"], [REPO_KEY, other_repo])]),
         (False, [("group", P1)], [])),
        ("a_host_leaves_its_only_group_with_a_repo",
         "host-b leaves the second group, the only one through which it reached the other repo: that "
         "group's scope and that repo's get a new key.",
         before, (two, [group(P1, ["host-a", "host-b"], [REPO_KEY]), group(P2, [], [REPO_KEY, other_repo])]),
         (False, [("group", P2), ("repo", other_repo)], [])),
        ("remove_host",
         "host-b leaves the list: the index key and every scope key it held are rotated (global, both "
         "groups', both repos'), and its own scope is deleted.",
         before, (["host-a"], [group(P1, ["host-a"], [REPO_KEY]), group(P2, [], [REPO_KEY, other_repo])]),
         (True, [("global", None), ("group", P1), ("group", P2), ("repo", other_repo), ("repo", REPO_KEY)],
          [("host", "host-b")])),
        ("group_remove",
         "The second group is removed: its scope is deleted, and the repo only it held gets a new key (its "
         "hosts no longer reach it).",
         before, (two, [group(P1, ["host-a", "host-b"], [REPO_KEY])]),
         (False, [("repo", other_repo)], [("group", P2)])),
        ("a_repo_leaves_a_group",
         "The second group drops a repo: the hosts that reached it only there lose it, so it gets a new "
         "key.",
         before, (two, [group(P1, ["host-a", "host-b"], [REPO_KEY]), group(P2, ["host-b"], [REPO_KEY])]),
         (False, [("repo", other_repo)], [])),
        ("a_host_joins",
         "A host joins the list and a group: nothing is rotated or deleted (the grants it lacks are what the "
         "list calls for).",
         (["host-a"], [group(P1, ["host-a"], [REPO_KEY])]),
         (two, [group(P1, ["host-a", "host-b"], [REPO_KEY])]),
         (False, [], [])),
    ]:
        got = change_calls_for(list_view(*start), list_view(*after), every)
        assert (got["index_key"], got["new_keys"], got["deleted"]) == expect, (name, got)
        changes.append({
            "name": name, "about": about, "before": view_json(*start), "after": view_json(*after),
            "scopes": [scope_json(sc) for sc in every],
            "expect": {"index_key": got["index_key"], "new_keys": [scope_json(sc) for sc in got["new_keys"]],
                       "deleted": [scope_json(sc) for sc in got["deleted"]]},
        })
    return {
        "about": (
            "Who holds which key. A view is the part of a verified device list that decides it: its current "
            "hosts and its live groups, each with its hosts and the repo keys it holds. `invalid`: views "
            "refused (malformed). `called_for`: the scopes, among those the directory holds, whose key each "
            "current host is granted (every one of them also holds the index grant). `changes`: what the "
            "change from `before` to `after` calls for among `scopes`: the scopes that get a new key, those "
            "deleted, and whether the index key is rotated."
        ),
        "invalid": invalid,
        "called_for": called,
        "changes": changes,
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


def build_reads(members, context, scopes, rows, by_scope, manifest_bytes, pins, directory, grants, rotations):
    """Whole reads of one name in one scope: this read's grants (indexes
    into `grants`), the floor, the directory (and, once, the directory
    fetched again), the scope's manifest and the row; each case breaks one
    rule or shows one path. All but the last are of the repo's
    ANTHROPIC_API_KEY; the last are of an account after a new index key
    (`rotations`), by a host whose floor is the directory before it. The
    outcome is derived by `read_model`; `value` is what a read that passes
    opens."""
    row = rows[2]
    p_scope = scopes["repo"]
    p_kid = SCOPE_KEYS["repo"][1]
    entries = by_scope["repo"]
    valid_grants = [0, 1, 2]
    with_next_kid = [0, 1, 2, 3]

    def signed(statement):
        return {"statement": statement.hex(), "signature": p256_sign(SIGNER_SECRET, statement).hex()}

    base = {
        "scope": scope_json(("repo", REPO_KEY)),
        "name": row["name"],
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
    for rotation in rotations:
        before, after, scope, ref = (rotation[k] for k in ("before", "after", "scope", "ref"))
        state = after["scopes"][scope]
        stored = next(r for r in state["rows"].values() if r["ref"] == ref)
        committed = before["directory"]["statement"]
        cases.append((
            f"after a new index key (the commit `{rotation['name']}`): the directory above the floor, at the "
            "new index kid, and the name under the new index key",
            {"scope": scope_json(scope), "name": ref,
             "scope_hmac": scope_hmac(after["index"][0], *scope).hex(),
             "name_hmac": parse_row(stored["statement"])["name_hmac"].hex(),
             "floor": {"counter": parse_directory(committed)["counter"], "hash": sha256(committed).hex()},
             "grant_refs": rotation["grant_refs"],
             "directory": signed(after["directory"]["statement"]),
             "manifest": signed(state["manifest"]["statement"]),
             "row": signed(stored["statement"]),
             "value_c1": stored["value_c1"], "name_c1": stored["name_c1"]},
            0,
        ))
    values = {row["name"]: row["value"], **{rotation["ref"]: rotation["value"] for rotation in rotations}}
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
        if want == 0:
            expect["value"] = values[c["name"]]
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
