#!/usr/bin/env python3
"""Generates, or checks, the project repos document vectors.

The formats are designs/projects.md §3 "The repos document" (its strict JSON,
its bounds, `repos_hash`, a host's acceptance in its order) and the `e1.`
field seal it is sealed with, the one of memory and vault fields
(designs/e2e-encryption.md "What gets encrypted"):
`e1.<kid>.<base64(nonce || ciphertext)>`, XChaCha20-Poly1305 under the account
key, the associated data `<record>\\n<field>`. This script writes them down a
second time with Python's standard library and the `cryptography` package only
(as scripts/gen-key-vectors.py), and no code of this repository: HChaCha20 is
written here from draft-irtf-cfrg-xchacha-03 §2.2, the ChaCha20-Poly1305 under
its subkey is `cryptography`'s.

Before it writes anything it reproduces known answers other code computed: the
draft's own HChaCha20 vector (§2.2.1) and the text the host's released seal
made (src/memory/account_keys.rs `E1_VECTOR`).

The account keys are r9 test keys, SHA-256(enc(["atem-r9-test-key", label])),
the ones keys/keys-v1.json publishes; never a real key. Every expectation is
derived by the reader and the acceptance written here, and the script refuses
unless each outcome is the one its case was built for.

Usage:
  python3 -I scripts/gen-repos-vectors.py OUT.json          # write
  python3 -I scripts/gen-repos-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/projects/project-repos-v1.json.
"""

import base64
import hashlib
import json
import os
import re
import struct
import sys
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# ------------------------------------------------------------ primitives


def sha256(data):
    return hashlib.sha256(data).digest()


def enc(fields):
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


def b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def hchacha20(key, nonce16):
    mask = 0xFFFFFFFF
    s = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key) + struct.unpack("<4I", nonce16))

    def quarter(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & mask
            v = s[z] ^ s[x]
            s[z] = ((v << r) | (v >> (32 - r))) & mask

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha(key, nonce):
    assert len(key) == 32 and len(nonce) == 24
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])), bytes(4) + nonce[16:]


# ---------------------------------------------------------- the field seal


def associated_data(record, field):
    return f"{record}\n{field}".encode()


def seal(kid, key, record, field, plain, nonce):
    if not plain:
        return ""
    cipher, short = xchacha(key, nonce)
    sealed = cipher.encrypt(short, plain, associated_data(record, field))
    return f"e1.{kid}.{base64.b64encode(nonce + sealed).decode()}"


class Refused(Exception):
    def __init__(self, code, reason=None):
        super().__init__(code, reason)
        self.code, self.reason = code, reason


def open_field(kid, key, record, field, text):
    if text == "":
        return b""
    parts = text.split(".", 2)
    if len(parts) != 3 or parts[0] != "e1":
        raise Refused("malformed")
    if parts[1] != kid:
        raise Refused("unavailable_kid")
    try:
        payload = base64.b64decode(parts[2], validate=True)
    except ValueError:
        raise Refused("invalid") from None
    if base64.b64encode(payload).decode() != parts[2]:
        raise Refused("invalid")
    if len(payload) < 40:
        raise Refused("too_short")
    cipher, short = xchacha(key, payload[:24])
    try:
        return cipher.decrypt(short, payload[24:], associated_data(record, field))
    except InvalidTag:
        raise Refused("auth_failed") from None


# ------------------------------------------------------ the repos document

FIELD = "atem-project-repos-v1"
MAX_BYTES = 65_536
MAX_REPOS = 256
UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")

TOO_LARGE = "a repos document is at most 65,536 bytes"
NOT_STRICT = "a repos document isn't strict JSON"
FIELDS = "a repos document is exactly {v, project_id, salt, repos}"
PROJECT_ID = "project_id isn't a lowercase UUID v4"
SALT = "salt isn't 32 bytes (base64url without padding)"
REPOS = "repos isn't an array of strings"
COUNT = "a project has 1 to 256 repos"
REPO = "a repo isn't canonical"
REPEATED = "a repo is repeated"
ORDER = "repos aren't sorted by bytes, each once"
NO_VERSION = "v is missing or isn't an integer"
VERSION = "v isn't 1"
DIGEST = "the document's SHA-256 isn't the entry's repos_hash"
PROJECT = "the document names another project than the entry"


WHITE_SPACE = "\t\n\x0b\x0c\r \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) + "\u2028\u2029\u202f\u205f\u3000"


# What no repo key holds (projects.md section 3).
EXCLUDED = "@:?#"


def ascii_lower(text):
    return text.translate({c: c + 32 for c in range(ord("A"), ord("Z") + 1)})


def repo_key_of_remote(url):
    """The repo key of a Git remote, or None (projects.md section 3)."""
    url = url.strip(WHITE_SPACE)
    if "://" in url:
        host, _, path = url.split("://", 1)[1].partition("/")
        host = re.sub(r"(:[0-9]+)+$", "", host.rsplit("@", 1)[-1], flags=re.ASCII)
    else:
        host, colon, path = url.partition(":")
        if not colon or "/" in host:
            return None
        host = host.rsplit("@", 1)[-1]
    key, before = ascii_lower(f"{host}/{path}"), None
    host, path = key.split("/", 1)
    while path != before:
        before = path
        path = path.strip("/")
        path = path[:-4] if path.endswith(".git") else path
    key = f"{host}/{path}"
    hidden = any(c in WHITE_SPACE or unicodedata.category(c) in ("Cc", "Cf") for c in key)
    # A repo key holds none of the four: such a remote has no key.
    excluded = any(c in EXCLUDED for c in key)
    return None if not host or not path or hidden or excluded or key.startswith("local:") else key


def repo_key_ok(key):
    return repo_key_of_remote("https://" + key) == key


def keys_of(labels):
    """The repo keys of a document's labels: each the label in ASCII lowercase, sorted by bytes."""
    keys = [ascii_lower(label) for label in labels]
    if not all(map(repo_key_ok, keys)):
        raise Refused("malformed", REPO)
    if len(set(keys)) != len(keys):
        raise Refused("malformed", REPEATED)
    return sorted(keys, key=str.encode)


def build(project_id, salt, repos):
    if not UUID4.fullmatch(project_id):
        raise Refused("malformed", PROJECT_ID)
    if len(salt) != 32:
        raise Refused("malformed", SALT)
    if not 1 <= len(repos) <= MAX_REPOS:
        raise Refused("malformed", COUNT)
    keys_of(repos)
    document = {"project_id": project_id, "repos": sorted(repos, key=str.encode), "salt": b64u(salt), "v": 1}
    data = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
    if len(data.encode()) > MAX_BYTES:
        raise Refused("malformed", TOO_LARGE)
    return data


def strict(data):
    def pairs(items):
        if len({k for k, _ in items}) != len(items):
            raise ValueError("duplicate key")
        return dict(items)

    def refuse(what):
        raise ValueError(what)

    def integer(text):
        value = int(text)
        return value if abs(value) <= 2**53 - 1 else refuse(text)

    try:
        text = data.decode()
        if text.startswith("\ufeff"):
            refuse("a byte order mark")
        value = json.loads(text, object_pairs_hook=pairs, parse_int=integer, parse_float=refuse, parse_constant=refuse)
        json.dumps(value, ensure_ascii=False).encode()  # a lone surrogate doesn't encode
        return value
    except ValueError:
        raise Refused("malformed", NOT_STRICT) from None


def read(document):
    """A document's bytes, or its text."""
    data = document.encode() if isinstance(document, str) else document
    if len(data) > MAX_BYTES:
        raise Refused("malformed", TOO_LARGE)
    value = strict(data)
    if not isinstance(value, dict):
        raise Refused("malformed", FIELDS)
    if type(value.get("v")) is not int:
        raise Refused("malformed", NO_VERSION)
    if value["v"] != 1:
        raise Refused("unsupported_version", VERSION)
    if set(value) != {"v", "project_id", "salt", "repos"}:
        raise Refused("malformed", FIELDS)
    project_id, salt, repos = value["project_id"], value["salt"], value["repos"]
    if not isinstance(project_id, str) or not UUID4.fullmatch(project_id):
        raise Refused("malformed", PROJECT_ID)
    if not isinstance(salt, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", salt):
        raise Refused("malformed", SALT)
    raw = base64.urlsafe_b64decode(salt + "=")
    if b64u(raw) != salt:
        raise Refused("malformed", SALT)
    if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
        raise Refused("malformed", REPOS)
    if not 1 <= len(repos) <= MAX_REPOS:
        raise Refused("malformed", COUNT)
    keys = keys_of(repos)
    texts = [r.encode() for r in repos]
    if any(a >= b for a, b in zip(texts, texts[1:])):
        raise Refused("malformed", ORDER)
    return {"project_id": project_id, "salt": raw.hex(), "labels": repos, "keys": keys}


def accept(text, entry_hash, entry_id):
    if sha256(text.encode()).hex() != entry_hash:
        raise Refused("digest_mismatch", DIGEST)
    document = read(text)
    if document["project_id"] != entry_id:
        raise Refused("wrong_project", PROJECT)
    return document


# --------------------------------------------------------------- the cases

ID = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3"
OTHER = "9b1d6c04-52af-4e37-8d20-c7f3a86e4b15"
ATEM = "github.com/agora-build/atem"
ASTATION = "github.com/agora-build/astation"
K_LABELS = {"b982533d": "K-gen-2", "7a3c9e10": "K-gen-3"}
K_PUBLISHED = {
    "b982533d": "b4de934ef65d84d7d59aaa8ac52cae52637309d16a45d3deacf1d65f9960ff1c",
    "7a3c9e10": "44f6bf2c49660d8025954e67cd0921095e9f17f6f754f0860127d0cdc3a8c3ae",
}
K = {kid: sha256(enc([b"atem-r9-test-key", label.encode()])) for kid, label in K_LABELS.items()}
OLD, NEW = "b982533d", "7a3c9e10"


def known_answers():
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a0000000031415927")
    want = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    assert hchacha20(key, nonce).hex() == want, "HChaCha20 differs from the draft"
    e1 = "e1.0123abcd.AAECAwQFBgcICQoLDA0ODxAREhMUFRYX3WTOpYpzKdEF9bZ23tEau96ycT/fld12nKOh2bIB"
    assert seal("0123abcd", b"\x07" * 32, "mem-1", "content", b"use port 27183", bytes(range(24))) == e1, "the host's e1 vector"
    assert {kid: k.hex() for kid, k in K.items()} == K_PUBLISHED, "the test keys of keys-v1.json"


def nonce_of(name):
    return sha256(enc([b"atem-repos-test-nonce", name.encode()]))[:24]


def salt_of(name):
    return sha256(enc([b"atem-repos-test-salt", name.encode()]))


def outcome(call, *args):
    """`(result, None)` or `(None, the refusal)`."""
    try:
        return call(*args), None
    except Refused as refused:
        return None, refused


def make():
    known_answers()

    seals = []
    for name, kid, key, record, field, plain, nonce in [
        ("the_hosts_own_vector", "0123abcd", b"\x07" * 32, "mem-1", "content", b"use port 27183", bytes(range(24))),
        ("not_ascii", OLD, K[OLD], "vault-1", "summary", "décrit 项目 🚀".encode(), nonce_of("not_ascii")),
        ("one_byte", OLD, K[OLD], "mem-1", "content", b"\x00", nonce_of("one_byte")),
        ("empty_stays_empty", OLD, K[OLD], "mem-1", "content", b"", nonce_of("empty_stays_empty")),
    ]:
        text = seal(kid, key, record, field, plain, nonce)
        assert open_field(kid, key, record, field, text) == plain
        seals.append({"name": name, "kid": kid, "key": key.hex(), "record": record, "field": field, "plain": plain.hex(), "nonce": nonce.hex(), "text": text})

    good = seals[1]["text"]
    payload = base64.b64decode(good.split(".")[2])
    changed = bytearray(payload)
    changed[-1] ^= 1
    opens = []
    for name, code, kid, record, field, text in [
        ("another_prefix", "malformed", OLD, "vault-1", "summary", "c1" + good[2:]),
        ("no_payload_part", "malformed", OLD, "vault-1", "summary", f"e1.{OLD}"),
        ("another_kid", "unavailable_kid", NEW, "vault-1", "summary", good),
        ("another_kid_and_not_base64", "unavailable_kid", NEW, "vault-1", "summary", f"e1.{OLD}.!"),
        ("not_base64", "invalid", OLD, "vault-1", "summary", f"e1.{OLD}.!!!!"),
        ("base64url", "invalid", OLD, "vault-1", "summary", f"e1.{OLD}.{b64u(bytes([255]) * 42)}"),
        ("no_padding", "invalid", OLD, "vault-1", "summary", f"e1.{OLD}.{base64.b64encode(bytes(40)).decode().rstrip('=')}"),
        ("39_bytes", "too_short", OLD, "vault-1", "summary", f"e1.{OLD}.{base64.b64encode(bytes(39)).decode()}"),
        ("another_record", "auth_failed", OLD, "vault-2", "summary", good),
        ("another_field", "auth_failed", OLD, "vault-1", "content", good),
        ("a_changed_text", "auth_failed", OLD, "vault-1", "summary", f"e1.{OLD}.{base64.b64encode(bytes(changed)).decode()}"),
    ]:
        _, refused = outcome(open_field, kid, K[kid], record, field, text)
        assert refused and refused.code == code, (name, refused)
        opens.append({"name": name, "kid": kid, "record": record, "field": field, "text": text, "code": code})

    documents = []
    for name, project_id, repos in [
        ("two_repos_given_unsorted", ID, [ATEM, ASTATION]),
        ("one_repo", OTHER, [ATEM]),
        ("sorted_by_bytes", ID, ["git.example.com/z", "git.example.com/é", "git.example.com/a-b", "git.example.com/a/b", "git.example.com/a+b"]),
        # U+FF5E sorts before U+1F600 by bytes, after it by UTF-16 code units.
        ("sorted_by_bytes_not_utf16", ID, ["git.example.com/\U0001f600", "git.example.com/\uff5e"]),
        ("not_ascii_uppercase", ID, ["git.example.com/\u00c9cole"]),
        # The labels keep their remotes' spelling; the keys sort differently.
        ("labels", ID, [ATEM, "github.com/Zed/Editor", "GitHub.com/Agora-Build/Astation"]),
        ("256_repos", ID, [f"git.example.com/team/repo-{i:03}" for i in reversed(range(256))]),
    ]:
        salt = salt_of(name)
        text = build(project_id, salt, repos)
        got = read(text)
        assert got["salt"] == salt.hex() and sorted(got["labels"]) == sorted(repos)
        sealed = {}
        for kid in (OLD, NEW):
            nonce = nonce_of(f"{name}/{kid}")
            sealed[kid] = {"nonce": nonce.hex(), "text": seal(kid, K[kid], project_id, FIELD, text.encode(), nonce)}
        documents.append({"name": name, "project_id": project_id, "salt": salt.hex(), "repos": repos, "labels": got["labels"], "keys": got["keys"], "document": text, "repos_hash": sha256(text.encode()).hex(), "sealed": sealed})
    two = documents[0]
    base = two["document"]

    salt = salt_of("refused").hex()
    long_keys = [f"git.example.com/{i:03}{'a' * 250}" for i in range(256)]
    build_refused = []
    for name, project_id, salt_hex, repos, reason in [
        ("uppercase_id", ID.upper(), salt, [ATEM], PROJECT_ID),
        ("id_of_another_version", ID.replace("-4b8a-", "-1b8a-"), salt, [ATEM], PROJECT_ID),
        ("salt_of_31_bytes", ID, salt[2:], [ATEM], SALT),
        ("salt_of_33_bytes", ID, salt + "00", [ATEM], SALT),
        ("no_repos", ID, salt, [], COUNT),
        ("257_repos", ID, salt, [f"h/{i}" for i in range(257)], COUNT),
        ("a_repeated_key", ID, salt, [ATEM, ASTATION, ATEM], REPEATED),
        ("two_labels_of_one_repo", ID, salt, [ATEM, "github.com/Agora-Build/Atem"], REPEATED),
        ("a_git_suffix_in_capitals", ID, salt, ["github.com/Agora-Build/Atem.GIT"], REPO),
        ("a_folder_key_in_capitals", ID, salt, ["Local:x/y"], REPO),
        ("a_remote_not_a_key", ID, salt, ["git@github.com:agora-build/atem.git"], REPO),
        ("a_git_suffix", ID, salt, [ATEM + ".git"], REPO),
        ("a_port", ID, salt, ["github.com:22/agora-build/atem"], REPO),
        ("credentials", ID, salt, ["git@github.com/agora-build/atem"], REPO),
        ("a_folder_key", ID, salt, ["local:atem"], REPO),
        ("a_trailing_slash", ID, salt, [ATEM + "/"], REPO),
        ("a_git_suffix_and_a_slash", ID, salt, [ATEM + "/.git/"], REPO),
        ("a_folder_key_with_a_path", ID, salt, ["local:x/y"], REPO),
        ("an_at_sign", ID, salt, ["github.com/agora-build/atem@v1"], REPO),
        ("a_colon", ID, salt, ["github.com/agora-build/a:tem"], REPO),
        ("a_question_mark", ID, salt, ["github.com/agora-build/atem?x=1"], REPO),
        ("a_number_sign", ID, salt, ["github.com/agora-build/atem#frag"], REPO),
        ("white_space", ID, salt, ["github.com/agora-build/a tem"], REPO),
        ("a_control_character", ID, salt, ["github.com/agora-build/a\x00tem"], REPO),
        ("a_format_character", ID, salt, ["github.com/agora-build/a\u200btem"], REPO),
        ("no_path", ID, salt, ["github.com"], REPO),
        ("too_large", ID, salt, long_keys, TOO_LARGE),
    ]:
        _, refused = outcome(build, project_id, bytes.fromhex(salt_hex), repos)
        assert refused and (refused.code, refused.reason) == ("malformed", reason), (name, refused)
        build_refused.append({"name": name, "project_id": project_id, "salt": salt_hex, "repos": repos, "code": refused.code, "reason": reason})

    # A document's bytes are its writer's: any strict JSON of the four fields.
    pretty = json.dumps({k: json.loads(base)[k] for k in ("v", "project_id", "salt", "repos")}, indent=1) + "\n"
    reads = []
    for name, text in [("another_key_order_and_white_space", pretty), ("escaped", base.replace("github.com/agora-build/atem", "github.com\\/agora-build\\/atem"))]:
        got = read(text)
        assert got["labels"] == two["labels"] and text != base
        reads.append({"name": name, "document": text, "repos_hash": sha256(text.encode()).hex(), **got})

    b64_salt = json.loads(base)["salt"]
    last = b64_salt[-1]
    loose = b64_salt[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(last) + 1]
    repos_text = json.dumps(two["labels"], separators=(",", ":"))
    read_refused = []

    def doc(old, new):
        assert old in base, old
        return base.replace(old, new)

    for name, text, code, reason in [
        ("not_json", "{", "malformed", NOT_STRICT),
        ("trailing_bytes", base + "{}", "malformed", NOT_STRICT),
        ("a_repeated_field", doc('"v":1', '"v":1,"v":1'), "malformed", NOT_STRICT),
        ("a_fraction", doc('"v":1', '"v":1.0'), "malformed", NOT_STRICT),
        ("an_array", "[]", "malformed", FIELDS),
        ("no_salt", doc(f'"salt":"{b64_salt}",', ""), "malformed", FIELDS),
        ("another_field", doc('"v":1', '"v":1,"name":"x"'), "malformed", FIELDS),
        ("a_lone_surrogate", doc(ATEM, ATEM + "\\ud800"), "malformed", NOT_STRICT),
        ("version_as_an_exponent", doc('"v":1', '"v":1e0'), "malformed", NOT_STRICT),
        ("version_2_to_the_53", doc('"v":1', '"v":9007199254740992'), "malformed", NOT_STRICT),
        ("no_version", doc(',"v":1', ""), "malformed", NO_VERSION),
        ("version_null", doc('"v":1', '"v":null'), "malformed", NO_VERSION),
        ("version_true", doc('"v":1', '"v":true'), "malformed", NO_VERSION),
        ("project_id_null", doc(f'"{ID}"', "null"), "malformed", PROJECT_ID),
        ("salt_null", doc(f'"{b64_salt}"', "null"), "malformed", SALT),
        ("repos_null", doc(repos_text, "null"), "malformed", REPOS),
        ("a_renamed_field", doc('"salt"', '"pepper"'), "malformed", FIELDS),
        ("uppercase_id", doc(ID, ID.upper()), "malformed", PROJECT_ID),
        ("salt_with_padding", doc(b64_salt, b64_salt + "="), "malformed", SALT),
        ("salt_with_loose_bits", doc(b64_salt, loose), "malformed", SALT),
        ("salt_of_31_bytes", doc(b64_salt, b64u(bytes(31))), "malformed", SALT),
        ("repos_not_an_array", doc(repos_text, f'"{ATEM}"'), "malformed", REPOS),
        ("a_repo_not_a_string", doc(repos_text, f'["{ATEM}",1]'), "malformed", REPOS),
        ("no_repos", doc(repos_text, "[]"), "malformed", COUNT),
        ("257_repos", doc(repos_text, json.dumps([f"h/{i:03}" for i in range(257)])), "malformed", COUNT),
        ("two_labels_of_one_repo", doc(repos_text, f'["github.com/Agora-Build/Atem","{ATEM}"]'), "malformed", REPEATED),
        ("labels_sorted_as_their_keys", doc(repos_text, f'["{ATEM}","github.com/Zed/Editor"]'), "malformed", ORDER),
        ("a_git_suffix", doc(ATEM, ATEM + ".git"), "malformed", REPO),
        ("a_folder_key", doc(ATEM, "local:x/y"), "malformed", REPO),
        ("sorted_by_utf16", doc(repos_text, '["git.example.com/\U0001f600","git.example.com/\uff5e"]'), "malformed", ORDER),
        ("unsorted", doc(repos_text, f'["{ATEM}","{ASTATION}"]'), "malformed", ORDER),
        ("a_repeated_key", doc(repos_text, f'["{ATEM}","{ATEM}"]'), "malformed", REPEATED),
        ("version_2", doc('"v":1', '"v":2'), "unsupported_version", VERSION),
        ("version_0", doc('"v":1', '"v":0'), "unsupported_version", VERSION),
        ("version_minus_1", doc('"v":1', '"v":-1'), "unsupported_version", VERSION),
        ("version_as_text", doc('"v":1', '"v":"1"'), "malformed", NO_VERSION),
        ("version_2_and_no_salt", doc('"v":1', '"v":2').replace(f'"salt":"{b64_salt}",', ""), "unsupported_version", VERSION),
    ]:
        _, refused = outcome(read, text)
        assert refused and (refused.code, refused.reason) == (code, reason), (name, refused)
        read_refused.append({"name": name, "document": text, "code": code, "reason": reason})
    # What a JSON string can't carry safely, as hex.
    read_refused_bytes = []
    for name, data in [
        ("a_byte_order_mark", b"\xef\xbb\xbf" + base.encode()),
        ("not_utf8", base.encode().replace(b"/atem", b"/\xff")),
    ]:
        _, refused = outcome(read, data)
        assert refused and (refused.code, refused.reason) == ("malformed", NOT_STRICT), (name, refused)
        read_refused_bytes.append({"name": name, "document_hex": data.hex(), "code": refused.code, "reason": refused.reason})
    # White space after the document, which strict JSON allows, up to a size.
    padded = []
    for size, reason in ((MAX_BYTES, None), (MAX_BYTES + 1, TOO_LARGE)):
        text = base + " " * (size - len(base.encode()))
        _, refused = outcome(read, text)
        assert (refused.reason if refused else None) == reason
        padded.append({"bytes": size, "repos_hash": sha256(text.encode()).hex(), "code": refused and refused.code, "reason": reason})

    v2 = doc('"v":1', '"v":2')
    bad = doc('"salt"', '"pepper"').replace('"v":1', '"v":2')
    fields = doc('"salt"', '"pepper"')
    not_json = v2 + "x"
    own = lambda text: sha256(text.encode()).hex()
    acceptance = []
    for name, text, entry_hash, entry_id, code in [
        ("accepted", base, two["repos_hash"], ID, None),
        ("accepted_as_its_writer_wrote_it", pretty, own(pretty), ID, None),
        ("the_same_repos_in_other_bytes", pretty, two["repos_hash"], ID, "digest_mismatch"),
        ("another_digest_and_not_json", "{", two["repos_hash"], ID, "digest_mismatch"),
        ("not_json", "{", own("{"), ID, "malformed"),
        ("not_json_and_version_2", not_json, own(not_json), ID, "malformed"),
        ("not_the_fields_and_version_2", bad, own(bad), ID, "unsupported_version"),
        ("not_the_fields_of_another_project", fields, own(fields), OTHER, "malformed"),
        ("version_2", v2, own(v2), ID, "unsupported_version"),
        ("version_2_of_another_project", v2, own(v2), OTHER, "unsupported_version"),
        ("another_project", base, two["repos_hash"], OTHER, "wrong_project"),
    ]:
        _, refused = outcome(accept, text, entry_hash, entry_id)
        assert (refused.code if refused else None) == code, (name, refused)
        acceptance.append({"name": name, "document": text, "entry": {"id": entry_id, "repos_hash": entry_hash}, "code": code, "reason": refused.reason if refused else None})

    remotes = []
    for remote, key in [
        ("git@github.com:Agora-Build/Atem.git", ATEM),
        ("ssh://nas/srv/app/.git", "nas/srv/app"),
        ("git@nas:srv/app/.git", "nas/srv/app"),
        ("https://example.com/project/.git", "example.com/project"),
        ("https://host/a.git.git", "host/a"),
        ("https://host/A.GIT/", "host/a"),
        ("https://git.example.com/\u00c9cole", "git.example.com/\u00c9cole"),
        ("https://host/.git", None),
        ("https://host/a b", None),
        ("https://local:x/y", None),
        # A key holds none of `@`, `:`, `?`, `#`: nothing is stripped or
        # guessed, the remote has no key. Git reads the first as the host
        # `user` and the path `TOKEN@github.com/org/repo.git`.
        ("user:TOKEN@github.com/org/repo.git", None),
        ("https://github.com/org/repo.git?x=1#frag", None),
        ("https://host/org/repo@v1", None),
        ("https://host/org/re:po", None),
        ("https://host/org/repo?x=1", None),
        ("https://host/org/repo#frag", None),
        # Credentials and a port before the path are dropped, as before.
        ("https://user:TOKEN@github.com/org/repo.git", "github.com/org/repo"),
        ("https://user@github.com:8443/org/repo.git", "github.com/org/repo"),
    ]:
        assert repo_key_of_remote(remote) == key and (key is None or repo_key_ok(key)), remote
        remotes.append({"remote": remote, "key": key})

    return {
        "comment": "A project's repos document (designs/projects.md §3) and the e1. field seal it is sealed with. Made by scripts/gen-repos-vectors.py. Every key is a test key, never a real one.",
        "inputs": {
            "keys_note": "SHA-256(enc([\"atem-r9-test-key\", label])), as keys/keys-v1.json publishes them",
            "k": {kid: {"label": K_LABELS[kid], "secret": K[kid].hex()} for kid in (OLD, NEW)},
            "field": FIELD,
        },
        "remotes": remotes,
        "field_seals": seals,
        "field_open_refused": opens,
        "documents": documents,
        "build_refused": build_refused,
        "reads": reads,
        "read_refused": read_refused,
        "read_refused_bytes": read_refused_bytes,
        "padded": {"document": base, "note": "the document, then spaces up to `bytes`", "cases": padded},
        "acceptance": acceptance,
    }


def main(argv):
    check = "--check" in argv
    paths = [a for a in argv if a != "--check"]
    if len(paths) != 1:
        print(__doc__)
        return 2
    text = json.dumps(make(), indent=2, ensure_ascii=False) + "\n"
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
