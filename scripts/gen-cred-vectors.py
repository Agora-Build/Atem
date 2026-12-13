#!/usr/bin/env python3
"""Generates, or checks, the account Credentials vectors (build step 5).

The formats are designs/e2e-encryption.md "Credentials formats (build step
5)", pinned for Atem #236. This script writes them down a second time, from
that text, with Python's standard library and the `cryptography` package
only (as scripts/check-r9-vectors.py), and no code of this repository:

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
(`atem_client::credentials`, to be written) uses, and a mismatch there is a
format question, not a primitive one.

The resolution cases (`resolve_anthropic`, `cred_get`) are derived by the
rules of "The `credentials` launch mode" and "Reading", written here as
small functions, not hand-typed.

Usage:
  python3 -I scripts/gen-cred-vectors.py OUT.json          # write
  python3 -I scripts/gen-cred-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/credentials/credentials-v1.json.
Until the owner decides who signs credential statements (the design's open
question 2), they use Atem's recommendation: a `signer` field naming the
device-list member whose P-256 `auth_key` signed. A different decision
changes the statements and their signatures; rerun this script.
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


def name_ok(name):
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


def ascii_lower(name):
    return name.translate({c: c + 32 for c in range(ord("A"), ord("Z") + 1)})


def i_name(index_key):
    return hkdf32(index_key, b"atem-idx-name-v1")


def i_scope(index_key):
    return hkdf32(index_key, b"atem-idx-scope-v1")


def scope_input(project_key):
    """`enc("global")`, or `enc("project", project_key)`."""
    if project_key is None:
        return enc(["global"])
    assert project_key and not project_key.startswith("local:")
    assert project_key == project_key.lower()
    return enc(["project", project_key])


def scope_hmac(index_key, project_key):
    return hmac256(i_scope(index_key), scope_input(project_key))


def name_hmac(index_key, scope, name):
    assert name_ok(name)
    return hmac256(i_name(index_key), enc([scope, ascii_lower(name)]))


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


def directory_entry(scope, manifest_counter):
    return enc([scope, u64(manifest_counter)])


def directory_statement(account, signer, counter, index_kid, entries):
    """`entries`: (scope_hmac, manifest counter); sorted by scope_hmac here."""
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


# ------------------------------------------- resolution (the rules)

KEY_NAMES = ("anthropic_api_key", "anthropic_auth_token")
BASE_URL = "anthropic_base_url"


def scopes_in_order(case):
    """Project first (unless there is none, or it is a `local:` key), then
    global: (scope, in_directory, granted, lowercased names)."""
    out = []
    project = case["project"]
    if project is not None and not project.startswith("local:"):
        p = case["scopes"]["project"]
        out.append(("project", p["in_directory"], p["granted"], {ascii_lower(n) for n in p["names"]}))
    g = case["scopes"]["global"]
    out.append(("global", g["in_directory"], g["granted"], {ascii_lower(n) for n in g["names"]}))
    return out


def resolve_anthropic(case):
    """The launch mode's rule: the first scope that holds a key is the one
    unit the key, its kind and ANTHROPIC_BASE_URL come from."""
    for scope, in_directory, granted, names in scopes_in_order(case):
        if not in_directory:
            continue
        if not granted:
            return {"refused": "cred_no_grant", "scope": scope}
        keys = [k for k in KEY_NAMES if k in names]
        if len(keys) == 2:
            return {"refused": "no_key", "scope": scope, "detail": "both"}
        if keys:
            return {
                "scope": scope,
                "key": keys[0].upper(),
                "header": "x-api-key" if keys[0] == "anthropic_api_key" else "authorization: Bearer",
                "base_url": BASE_URL.upper() if BASE_URL in names else None,
            }
    return {"refused": "no_key"}


def cred_get(case):
    """`atem cred get <name>` (no --project/--global): exit code and scope."""
    want = ascii_lower(case["name"])
    for scope, in_directory, granted, names in scopes_in_order(case):
        if not in_directory:
            continue
        if not granted:
            return {"exit": 3, "scope": scope}
        if want in names:
            return {"exit": 0, "scope": scope}
    return {"exit": 2}


# --------------------------------------------------------- the vectors


def build():
    self_check()
    account = "acct-1"
    signer = "mgr-1"
    signer_secret = b"\x55" * 32
    signer_pub = p256_public(signer_secret)
    device_id = "dev-1"
    device_secret = b"\x11" * 32
    device_pub = x25519_public(device_secret)
    index_key = b"\x12" * 32
    index_kid = "1d2e3f40"
    project_key = "github.com/agora-build/dialf"
    scope_keys = {
        "global": (b"\x13" * 32, "2a3b4c5d"),
        "project": (b"\x14" * 32, "3c4d5e6f"),
    }
    scopes = {
        "global": scope_hmac(index_key, None),
        "project": scope_hmac(index_key, project_key),
    }
    rows_in = [
        ("global", "ANTHROPIC_API_KEY", 2, "sk-ant-test-global"),
        ("global", "OPENAI_API_KEY", 1, "sk-openai-test-global"),
        ("project", "ANTHROPIC_API_KEY", 3, "sk-ant-test-dialf"),
        ("project", "ANTHROPIC_BASE_URL", 1, "https://gateway.example.com/anthropic"),
    ]
    manifest_counters = {"global": 3, "project": 5}
    dir_counter = 7

    def sign(statement):
        return p256_sign(signer_secret, statement)

    rows = []
    by_scope = {"global": [], "project": []}
    for i, (scope, name, version, value) in enumerate(rows_in):
        key, kid = scope_keys[scope]
        nhmac = name_hmac(index_key, scopes[scope], name)
        v_nonce = bytes([0xA0 + i]) * 24
        n_nonce = bytes([0xB0 + i]) * 24
        v_aad = value_aad(account, scopes[scope], kid, nhmac, version)
        n_aad = name_aad(account, scopes[scope], kid, nhmac, version)
        v_c1 = c1(kid, key, v_nonce, value.encode("utf-8"), v_aad)
        n_c1 = c1(kid, key, n_nonce, name.encode("utf-8"), n_aad)
        statement = row_statement(
            account, signer, scopes[scope], kid, nhmac, version, ct_hash(v_c1), ct_hash(n_c1)
        )
        signature = sign(statement)
        assert p256_verify(signer_pub, signature, statement)
        # Round trip: the value and the display name open with their AAD only.
        payload = base64.b64decode(v_c1.split(".", 2)[2])
        assert xchacha_open(key, payload[:24], payload[24:], v_aad) == value.encode()
        rows.append(
            {
                "scope": scope,
                "name": name,
                "version": version,
                "value": value,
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
                "signature": signature.hex(),
            }
        )
        by_scope[scope].append((nhmac, version, ct_hash(v_c1)))

    manifests = []
    for scope in ("global", "project"):
        key, kid = scope_keys[scope]
        statement = manifest_statement(
            account, signer, scopes[scope], kid, manifest_counters[scope], by_scope[scope]
        )
        manifests.append(
            {
                "scope": scope,
                "kid": kid,
                "counter": manifest_counters[scope],
                "entries": [
                    {"name_hmac": e[0].hex(), "version": e[1], "ct_hash": e[2].hex()}
                    for e in sorted(by_scope[scope], key=lambda e: e[0])
                ],
                "statement": statement.hex(),
                "signature": sign(statement).hex(),
            }
        )

    dir_entries = [(scopes[s], manifest_counters[s]) for s in ("global", "project")]
    directory = directory_statement(account, signer, dir_counter, index_kid, dir_entries)
    directory_vector = {
        "counter": dir_counter,
        "index_kid": index_kid,
        "entries": [
            {"scope_hmac": s.hex(), "manifest_counter": c}
            for s, c in sorted(dir_entries, key=lambda e: e[0])
        ],
        "statement": directory.hex(),
        "signature": sign(directory).hex(),
    }

    grants = []
    grants_in = [
        ("index", index_kid, b"", index_key, b"\xe1" * 32),
        ("scope", scope_keys["global"][1], scopes["global"], scope_keys["global"][0], b"\xe2" * 32),
        ("scope", scope_keys["project"][1], scopes["project"], scope_keys["project"][0], b"\xe3" * 32),
    ]
    for kind, kid, scope, key, ikm_e in grants_in:
        info = grant_info(account, kind, device_id, device_pub, kid, scope)
        encapped, ciphertext = hpke_seal(device_pub, info, key, ikm_e)
        assert hpke_open(device_secret, encapped, ciphertext, info) == key
        sealed = sealed_hash(encapped, ciphertext)
        statement = grant_statement(
            account, signer, kind, device_id, device_pub, kid, scope, dir_counter, sealed
        )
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

    refusals = build_refusals(
        account, signer, sign, scopes, scope_keys, by_scope, manifest_counters, rows, grants, device_id,
        device_pub, dir_counter, index_kid,
    )

    resolve_cases = build_resolve_cases(project_key)
    get_cases = build_get_cases(project_key)

    return {
        "schema": "atem-cred-vectors-v1",
        "about": (
            "Account Credentials (designs/e2e-encryption.md \"Credentials formats (build step 5)\", "
            "Atem #236). All bytes are lowercase hex unless the field is a c1. text or a name. "
            "Generated by scripts/gen-cred-vectors.py, which first reproduces the Rust code's own "
            "known answers. Signatures are RFC 6979 with low S: the p256 crate reproduces them "
            "byte for byte; CryptoKit's are randomized, so Swift checks they verify. The HPKE "
            "seals' ephemeral keys are DeriveKeyPair(ikm_e). Statements use a `signer` field "
            "(Atem's recommendation for the open signer question); rerun the script if the "
            "owner decides otherwise."
        ),
        "inputs": {
            "account": account,
            "signer": signer,
            "signer_p256_secret": signer_secret.hex(),
            "device_id": device_id,
            "device_x25519_secret": device_secret.hex(),
            "index_key": index_key.hex(),
            "index_kid": index_kid,
            "project_key": project_key,
            "scope_keys": {s: {"key": k.hex(), "kid": kid} for s, (k, kid) in scope_keys.items()},
        },
        "derived": {
            "signer_pub": signer_pub.hex(),
            "device_pub": device_pub.hex(),
            "i_name": i_name(index_key).hex(),
            "i_scope": i_scope(index_key).hex(),
            "scope_input_global": scope_input(None).hex(),
            "scope_input_project": scope_input(project_key).hex(),
            "scope_hmac_global": scopes["global"].hex(),
            "scope_hmac_project": scopes["project"].hex(),
        },
        "names": {
            "valid": ["A", "OPENAI_API_KEY", "a.b-c_d", "9lives", "x" * 64],
            "invalid": ["", "_lead", ".env", "-x", "x" * 65, "has space", "café", "a/b", "a\nb"],
            "same_hmac": {
                "scope": "project",
                "spellings": ["OpenAI_API_Key", "OPENAI_API_KEY", "openai_api_key"],
                "name_hmac": name_hmac(index_key, scopes["project"], "openai_api_key").hex(),
            },
            "per_scope": {
                "name": "OPENAI_API_KEY",
                "global": name_hmac(index_key, scopes["global"], "OPENAI_API_KEY").hex(),
                "project": name_hmac(index_key, scopes["project"], "OPENAI_API_KEY").hex(),
            },
        },
        "rows": rows,
        "manifests": manifests,
        "directory": directory_vector,
        "grants": grants,
        "refusals": refusals,
        "resolve_anthropic": resolve_cases,
        "cred_get": get_cases,
    }


def flip_s(signature):
    """The same signature with high S (n - s): valid ECDSA, refused by atem."""
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_N - s).to_bytes(32, "big")


def build_refusals(
    account, signer, sign, scopes, scope_keys, by_scope, counters, rows, grants, device_id, device_pub,
    dir_counter, index_kid,
):
    """Statements a reader must refuse, each signed (so only the rule refuses
    it), with the reason class: `malformed` (the statement's own syntax),
    `bad_signature`, `mismatch` (against another verified value)."""
    out = []
    p_scope = scopes["project"]
    p_kid = scope_keys["project"][1]
    entries = sorted(by_scope["project"], key=lambda e: e[0])

    def case(name, kind, statement, signature, expect, reason):
        out.append(
            {
                "name": name,
                "kind": kind,
                "statement": statement.hex(),
                "signature": signature.hex(),
                "expect": expect,
                "reason": reason,
            }
        )

    unsorted = enc(
        ["atem-cred-manifest-v1", account, signer, p_scope, p_kid, u64(counters["project"])]
        + [manifest_entry(*e) for e in reversed(entries)]
    )
    case("manifest entries out of order", "manifest", unsorted, sign(unsorted), "malformed",
         "entries must be in strictly ascending name_hmac order")
    twice = enc(
        ["atem-cred-manifest-v1", account, signer, p_scope, p_kid, u64(counters["project"])]
        + [manifest_entry(*entries[0]), manifest_entry(*entries[0])]
    )
    case("manifest names one credential twice", "manifest", twice, sign(twice), "malformed",
         "a name_hmac appears at most once")
    four = enc(
        ["atem-cred-manifest-v1", account, signer, p_scope, p_kid, u64(counters["project"])]
        + [enc([entries[0][0], u64(entries[0][1]), entries[0][2], b"extra"])]
    )
    case("manifest entry with four sub-fields", "manifest", four, sign(four), "malformed",
         "an entry is exactly enc(name_hmac, version, ct_hash)")
    zero_version = enc(
        ["atem-cred-manifest-v1", account, signer, p_scope, p_kid, u64(counters["project"])]
        + [enc([entries[0][0], u64(0), entries[0][2]])]
    )
    case("manifest entry at version 0", "manifest", zero_version, sign(zero_version), "malformed",
         "versions start at 1")
    s_twice = enc(
        ["atem-scope-directory-v1", account, signer, u64(dir_counter), index_kid]
        + [directory_entry(p_scope, 5), directory_entry(p_scope, 5)]
    )
    case("directory names one scope twice", "directory", s_twice, sign(s_twice), "malformed",
         "entries must be in strictly ascending scope_hmac order")
    short = enc(
        ["atem-scope-directory-v1", account, signer, u64(dir_counter), index_kid]
        + [directory_entry(p_scope[:31], 5)]
    )
    case("directory scope_hmac of 31 bytes", "directory", short, sign(short), "malformed",
         "a scope_hmac is exactly 32 bytes")
    bad_kid = enc(["atem-scope-directory-v1", account, signer, u64(dir_counter), "1D2E3F40"])
    case("directory index kid in upper case", "directory", bad_kid, sign(bad_kid), "malformed",
         "a kid is 8 lowercase hex characters")
    row = rows[2]
    row_bytes = bytes.fromhex(row["statement"])
    eight = enc(
        [
            "atem-cred-row-v1", account, signer, p_scope, p_kid, bytes.fromhex(row["name_hmac"]),
            u64(row["version"]), bytes.fromhex(row["ct_hash"]),
        ]
    )
    case("row statement without the display name's hash", "row", eight, sign(eight), "malformed",
         "atem-cred-row-v1 has exactly 9 fields")
    case("row signature with high S", "row", row_bytes, flip_s(bytes.fromhex(row["signature"])),
         "bad_signature", "a P-256 signature must be low S")
    other = p256_sign(b"\x56" * 32, row_bytes)
    case("row signed by another key", "row", row_bytes, other, "bad_signature",
         "the signature must verify with the signer's auth_key")
    wrong_hash = enc(
        [
            "atem-cred-row-v1", account, signer, p_scope, p_kid, bytes.fromhex(row["name_hmac"]),
            u64(row["version"]), sha256(base64.b64decode(row["value_c1"].split(".", 2)[2])),
            bytes.fromhex(row["name_ct_hash"]),
        ]
    )
    case("row ct_hash over the decoded bytes, not the c1. text", "row", wrong_hash, sign(wrong_hash),
         "mismatch", "ct_hash is SHA-256 of the exact c1. text; this row doesn't match its value or the manifest")
    g_kid = scope_keys["global"][1]
    other_kid = enc(
        [
            "atem-cred-row-v1", account, signer, p_scope, g_kid, bytes.fromhex(row["name_hmac"]),
            u64(row["version"]), bytes.fromhex(row["ct_hash"]), bytes.fromhex(row["name_ct_hash"]),
        ]
    )
    case("row kid differs from its value's c1. kid", "row", other_kid, sign(other_kid), "mismatch",
         "the c1. text's kid, the row's kid and the manifest's kid are one kid")
    index_with_scope = grant_statement(
        account, signer, "index", device_id, device_pub, index_kid, p_scope, dir_counter,
        bytes.fromhex(grants[0]["sealed_hash"]),
    )
    case("index grant naming a scope", "grant", index_with_scope, sign(index_with_scope), "malformed",
         "an index grant's scope_hmac is the empty field")
    scope_without = grant_statement(
        account, signer, "scope", device_id, device_pub, p_kid, b"", dir_counter,
        bytes.fromhex(grants[2]["sealed_hash"]),
    )
    case("scope grant naming no scope", "grant", scope_without, sign(scope_without), "malformed",
         "a scope grant's scope_hmac is 32 bytes")
    k_kind = grant_statement(
        account, signer, "K", device_id, device_pub, "0123abcd", b"", dir_counter,
        bytes.fromhex(grants[0]["sealed_hash"]),
    )
    case("credential grant of type K", "grant", k_kind, sign(k_kind), "malformed",
         "atem-cred-grant-v1 carries index and scope keys only; K stays atem-grant-v1")
    return out


def scenario(title, project, project_scope, global_scope, **extra):
    return {
        "case": title,
        "project": project,
        "scopes": {"project": project_scope, "global": global_scope},
        **extra,
    }


def S(in_directory=True, granted=True, names=()):
    return {"in_directory": in_directory, "granted": granted, "names": list(names)}


def build_resolve_cases(project):
    cases = [
        scenario("project key and base URL", project,
                 S(names=["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"]), S(names=["ANTHROPIC_API_KEY"])),
        scenario("a project base URL never goes with the global key", project,
                 S(names=["ANTHROPIC_BASE_URL"]), S(names=["ANTHROPIC_API_KEY"])),
        scenario("global key with its own base URL", project,
                 S(names=["OPENAI_API_KEY"]), S(names=["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"])),
        scenario("project scope not granted: no fallback", project,
                 S(granted=False, names=["ANTHROPIC_API_KEY"]), S(names=["ANTHROPIC_API_KEY"])),
        scenario("project has no scope: global", project,
                 S(in_directory=False, granted=False), S(names=["ANTHROPIC_API_KEY"])),
        scenario("a local: key has no project scope", "local:scratch",
                 S(names=["ANTHROPIC_API_KEY"]), S(names=["ANTHROPIC_AUTH_TOKEN"])),
        scenario("no project at all", None,
                 S(names=["ANTHROPIC_API_KEY"]), S(names=["ANTHROPIC_API_KEY"])),
        scenario("auth token in the project scope", project,
                 S(names=["ANTHROPIC_AUTH_TOKEN"]), S(names=["ANTHROPIC_API_KEY"])),
        scenario("both kinds in one scope", project,
                 S(names=["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]), S(names=["ANTHROPIC_API_KEY"])),
        scenario("no key anywhere", project,
                 S(names=["ANTHROPIC_BASE_URL"]), S(names=["OPENAI_API_KEY"])),
        scenario("global scope not granted", project,
                 S(in_directory=False, granted=False), S(granted=False, names=["ANTHROPIC_API_KEY"])),
        scenario("no scope at all", project,
                 S(in_directory=False, granted=False), S(in_directory=False, granted=False)),
        scenario("names match case-insensitively", project,
                 S(names=["anthropic_api_key"]), S()),
    ]
    for c in cases:
        c["expect"] = resolve_anthropic(c)
    return cases


def build_get_cases(project):
    cases = [
        scenario("found in the project scope", project,
                 S(names=["OPENAI_API_KEY"]), S(names=["OPENAI_API_KEY"]), name="OPENAI_API_KEY"),
        scenario("not in the project's manifest: global", project,
                 S(names=["OTHER"]), S(names=["OPENAI_API_KEY"]), name="openai_api_key"),
        scenario("project scope not granted: exit 3, no fallback", project,
                 S(granted=False), S(names=["OPENAI_API_KEY"]), name="OPENAI_API_KEY"),
        scenario("project has no scope: global", project,
                 S(in_directory=False, granted=False), S(names=["OPENAI_API_KEY"]), name="OPENAI_API_KEY"),
        scenario("found nowhere", project,
                 S(names=["OTHER"]), S(names=["OTHER"]), name="OPENAI_API_KEY"),
        scenario("a local: key reads global only", "local:scratch",
                 S(names=["OPENAI_API_KEY"]), S(), name="OPENAI_API_KEY"),
        scenario("global exists but isn't granted", project,
                 S(names=["OTHER"]), S(granted=False, names=["OPENAI_API_KEY"]), name="OPENAI_API_KEY"),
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
