#!/usr/bin/env python3
"""Generates, or checks, the memory, skill and vault row vectors.

The rows are designs/memory-and-vault-scopes.md's: the four scope fields, a
memory fact, a skill version, a vault and the directory of repo names, sealed
with the `e1.` field seal and hashed with the `h1.` keyed hash of
designs/e2e-encryption.md "What gets encrypted"; and stored rows sealed again
under a new account key. This script writes them down a second time with Python's
standard library and the `cryptography` package only (as
scripts/gen-repos-vectors.py), and no code of this repository.

Before it writes anything it reproduces known answers other code computed:
HChaCha20's own vector (draft-irtf-cfrg-xchacha-03 §2.2.1), the host's sealed
fact and keyed hash (src/memory/account_keys.rs `E1_VECTOR`, `H1_VECTOR`) and
the host's sealed skill file (fixtures/skills-wire/atem-envelope.json, read
beside the file this script writes): a file is bound to `file:<the path's
sealed text>`.

The account keys are r9 test keys, SHA-256(enc(["atem-r9-test-key", label])),
the ones keys/keys-v1.json publishes; never a real key. Every expectation is
derived by the readers written here, and the script refuses unless each
outcome is the one its case was built for.

Usage:
  python3 -I scripts/gen-row-vectors.py OUT.json          # write
  python3 -I scripts/gen-row-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/rows/rows-v1.json.
"""

import base64
import hashlib
import hmac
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


# ---------------------------------------------------------------- the rows

WHITE_SPACE = "\t\n\x0b\x0c\r \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) + "\u2028\u2029\u202f\u205f\u3000"
# What no repo key holds (projects.md section 3).
EXCLUDED = "@:?#"
UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
ATEM_ID = re.compile(r"[A-Za-z0-9-]{1,128}")
KEYED_HASH = re.compile(r"h1\.[A-Za-z0-9_:-]{1,64}\.[0-9a-f]{64}")
DIRECTORY = "atem.repos"


def bad_row():
    return Refused("bad_row")


def keyed_hash(kid, key, value):
    return f"h1.{kid}.{hmac.new(key, value, hashlib.sha256).hexdigest()}"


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


def label_ok(label):
    """Whether a repo's name is one Git spells: its key is a repo key."""
    return repo_key_ok(ascii_lower(label))


def scope_of(kind, ident=""):
    fields = {"scope": kind, "host": "", "project": "", "repo": ""}
    if kind != "global":
        fields[kind] = ident
    return fields


def read_scope(fields):
    """A row's four scope fields: the one the scope names, by its rule."""
    kind = fields["scope"]
    rules = {"global": None, "host": ATEM_ID, "project": UUID4, "repo": KEYED_HASH}
    if kind not in rules:
        raise bad_row()
    for name in ("host", "project", "repo"):
        if name != kind and fields[name] != "":
            raise bad_row()
    if kind != "global" and not rules[kind].fullmatch(fields[kind]):
        raise bad_row()
    return fields


def repo_scope(kid, key, repo_key):
    if not repo_key_ok(repo_key):
        raise bad_row()
    return read_scope(scope_of("repo", keyed_hash(kid, key, repo_key.encode())))


def open_text(kid, key, record, field, text):
    try:
        return open_field(kid, key, record, field, text).decode()
    except UnicodeDecodeError:
        raise bad_row() from None


def is_sealed(text):
    """An `e1.` text by its form: a kid, base64 of a nonce and a tag."""
    match = re.fullmatch(r"e1\.[0-9a-f]{8}\.([A-Za-z0-9+/]+={0,2})", text)
    if not match:
        return False
    try:
        payload = base64.b64decode(match[1], validate=True)
    except ValueError:
        return False
    return len(payload) >= 40 and base64.b64encode(payload).decode() == match[1]


def skill_record(scope, name, version):
    return f"{scope['scope']}:{name}:{version}"


def check_paths(paths):
    if "" in paths or len(set(paths)) != len(paths):
        raise bad_row()


def skill_hash(kid, key, files):
    digest = hashlib.sha256()
    for path, data in sorted(files, key=lambda file: file[0].encode()):
        digest.update(path.encode() + b"\0" + struct.pack("<Q", len(data)) + data)
    return keyed_hash(kid, key, digest.hexdigest().encode())


def open_skill(kid, key, record, files):
    """A row's `files`: each sealed path with its sealed file, or `""`."""
    if not all(is_sealed(path) and (file == "" or is_sealed(file)) for path, file in files.items()):
        raise bad_row()
    opened = []
    for sealed_path, file in files.items():
        path = open_text(kid, key, record, "path", sealed_path)
        opened.append((path, open_field(kid, key, record, f"file:{sealed_path}", file)))
    check_paths([path for path, _ in opened])
    return opened


def read_directory(kid, key, record, texts):
    """Each repo's label by its key's hash; of several, the least by bytes."""
    names, skipped = {}, 0
    for text in texts:
        try:
            name = open_text(kid, key, record, "content", text)
        except Refused:
            name = ""
        if label_ok(name):
            repo = keyed_hash(kid, key, ascii_lower(name).encode())
            names[repo] = min(name, names.get(repo, name), key=str.encode)
        else:
            skipped += 1
    return names, skipped


# --------------------------------------------- a row sealed again under KID


def kid_of(text):
    return text.split(".")[1]


def names_only(kid, texts):
    """Whether each of a row's texts and hashes is empty or under `kid`."""
    return all(text == "" or re.match(rf"[eh]1\.{re.escape(kid)}\.", text) for text in texts)


class Resealer:
    """A stored row, all or some of it under the older `HELD_KIDS`, sealed
    again under `KID`: the body that replaces it, or why there is none."""

    def __init__(self, name, repos):
        self.name, self.repo_keys, self.count = name, list(map(ascii_lower, repos)), 0

    def key(self, kid):
        if kid not in HELD_KIDS:
            raise Refused("unavailable_kid")
        return K[kid]

    def again(self, record, field, text, new_field=None):
        """`text` opened under the key it names, and sealed under `KID`."""
        if text == "":
            return b"", ""
        if not text.startswith("e1."):
            raise Refused("malformed")
        plain = open_field(kid_of(text), self.key(kid_of(text)), record, field, text)
        self.count += 1
        made = sealed(f"reseal/{self.name}/{self.count}", record, new_field or field, plain)
        return plain, made["text"]

    def scope(self, scope):
        """The row's scope with its repo hashed under `KID`; None when no
        repo key has the stored hash."""
        if names_only(KID, [scope["repo"]]):
            return scope
        kid, key = kid_of(scope["repo"]), self.key(kid_of(scope["repo"]))
        for repo_key in self.repo_keys:
            if keyed_hash(kid, key, repo_key.encode()) == scope["repo"]:
                return repo_scope(KID, KEY, repo_key)
        return None

    def fact(self, row):
        if names_only(KID, [row["scope"]["repo"], row["content"], row["content_hash"]]):
            return "unchanged"
        scope = self.scope(row["scope"])
        if scope is None:
            return "unnamed_repo"
        plain, content = self.again(row["id"], "content", row["content"])
        content_hash = keyed_hash(KID, KEY, plain) if plain else ""
        return {"op": "rewrite", "id": row["id"], "repo": scope["repo"], "content": content, "content_hash": content_hash}

    def skill(self, row):
        texts = [text for file in row["files"].items() for text in file]
        if names_only(KID, [row["scope"]["repo"], row["content_hash"], *texts]):
            return "unchanged"
        scope = self.scope(row["scope"])
        if scope is None:
            return "unnamed_repo"
        record = skill_record(scope, row["skill"], row["version"])
        files, plain_files = {}, []
        for sealed_path, file in row["files"].items():
            path, new_path = self.again(record, "path", sealed_path)
            plain, files[new_path] = self.again(record, f"file:{sealed_path}", file, f"file:{new_path}")
            plain_files.append((path.decode(), plain))
        body = {"op": "rewrite", **scope, "old_repo": row["scope"]["repo"], "name": row["skill"], "version": row["version"]}
        return {**body, "files_encoding": "e1-text", "files": files, "content_hash": skill_hash(KID, KEY, plain_files)}

    def vault(self, row):
        older = [entry for entry in row["entries"] if not names_only(KID, [entry["content"]])]
        if names_only(KID, [row["scope"]["repo"], row["summary"]]) and not older:
            return "unchanged"
        scope = self.scope(row["scope"])
        if scope is None:
            return "unnamed_repo"
        summary = self.again(row["id"], "summary", row["summary"])[1]
        entries = [{**entry, "content": self.again(row["id"], "content", entry["content"])[1]} for entry in older]
        repo = {"repo": scope["repo"]} if scope["scope"] == "repo" else {}
        return {"summary": summary, **repo, "entries": entries}


def resealed(kind, name, gives, row, repo_keys):
    """One case: the row, and what sealing it again gives."""
    try:
        got = getattr(Resealer(f"{kind}/{name}", repo_keys), kind)(row)
    except Refused as refused:
        assert refused.code == gives, (name, refused.code)
        return {"name": name, "row": row, "gives": "refused", "code": gives}
    assert gives == (got if isinstance(got, str) else "rewrite"), (name, got)
    return {"name": name, "row": row, "gives": gives, **({} if isinstance(got, str) else {"body": got})}


# --------------------------------------------------------------- the cases

K_LABELS = {"b982533d": "K-gen-2", "7a3c9e10": "K-gen-3", "5d1f0c24": "K-gen-4"}
K_PUBLISHED = {
    "b982533d": "b4de934ef65d84d7d59aaa8ac52cae52637309d16a45d3deacf1d65f9960ff1c",
    "7a3c9e10": "44f6bf2c49660d8025954e67cd0921095e9f17f6f754f0860127d0cdc3a8c3ae",
    "5d1f0c24": "bd84f61bb457df43328392061c9853bddf60d589b41eedafa6f326548de085e1",
}
K = {kid: sha256(enc([b"atem-r9-test-key", label.encode()])) for kid, label in K_LABELS.items()}
KID, OTHER_KID = "7a3c9e10", "b982533d"
KEY = K[KID]
# What the rows sealed again were under (a kid tells no order). An app holds the
# keys of HELD_KIDS; no case holds the one of LOST_KID.
OLD_KID, OLDEST_KID, LOST_KID = OTHER_KID, "5d1f0c24", "0123abcd"
HELD_KIDS = [OLDEST_KID, OLD_KID, KID]

HOST = "Genie-dc1649f-956631ec"
PROJECT = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3"
ATEM = "github.com/agora-build/atem"
ATEM_LABEL = "github.com/Agora-Build/Atem"
FACT, OTHER_FACT = "mem_5b1e0c7a9d2f4e3688a1c4f07be9d215", "mem_e07c2a1b4d5f46988b3d6a9f10c2e574"
VAULT, OTHER_VAULT, REPOS_VAULT = "v-8ut37j7X", "v-2kd91mQa", "v-r3p0sDir"


def known_answers(out):
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a0000000031415927")
    want = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    assert hchacha20(key, nonce).hex() == want, "HChaCha20 differs from the draft"
    sevens = b"\x07" * 32
    e1 = "e1.0123abcd.AAECAwQFBgcICQoLDA0ODxAREhMUFRYX3WTOpYpzKdEF9bZ23tEau96ycT/fld12nKOh2bIB"
    assert seal("0123abcd", sevens, "mem-1", "content", b"use port 27183", bytes(range(24))) == e1, "the host's e1 vector"
    h1 = "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6"
    assert keyed_hash("0123abcd", sevens, b"github.com/agora/atem") == h1, "the host's h1 vector"
    with open(os.path.join(os.path.dirname(os.path.abspath(out)), "..", "skills-wire", "atem-envelope.json"), encoding="utf-8") as f:
        wire = json.load(f)
    path, file = wire["path"], wire["file"]
    record = skill_record(scope_of("global"), "demo", 1)
    files = {path["envelope"]: file["envelope"]}
    opened = open_skill(wire["kid"], bytes.fromhex(wire["key_hex"]), record, files)
    assert opened == [(path["plain"], file["plain"].encode())], "the host's skill file"
    assert {kid: k.hex() for kid, k in K.items()} == K_PUBLISHED, "the test keys of keys-v1.json"


def sealed(name, record, field, plain, kid=KID):
    """One sealed text with every input written out."""
    nonce = sha256(enc([b"atem-rows-test-nonce", name.encode()]))[:24]
    data = plain if isinstance(plain, bytes) else plain.encode()
    text = seal(kid, K[kid], record, field, data, nonce)
    assert open_field(kid, K[kid], record, field, text) == data
    return {"record": record, "field": field, "plain_hex": data.hex(), "nonce": nonce.hex(), "text": text}


def refused_as(code, name, call, *args):
    try:
        call(*args)
    except Refused as refused:
        assert refused.code == code, (name, refused.code)
        return
    raise AssertionError(f"{name}: not refused")


def reseal_cases():
    """Stored rows, most of them under OLD_KID, sealed again under KID."""
    old = K[OLD_KID]
    # As the directory gives them: labels, or keys where none is known.
    repo_keys = ["gitlab.example/tools/build", ATEM_LABEL]
    a_repo = repo_scope(OLD_KID, old, ATEM)
    oldest_repo = repo_scope(OLDEST_KID, K[OLDEST_KID], ATEM)
    the_repo = repo_scope(KID, KEY, ATEM)
    unnamed = repo_scope(OLD_KID, old, "github.com/agora-build/astation")
    a_project, everywhere = scope_of("project", PROJECT), scope_of("global")

    def under_lost(text):
        return text.replace(OLD_KID, LOST_KID)

    content = "Run the checks before a release \u2192 always."

    def text(name, record, field, plain, kid=OLD_KID):
        return sealed(f"stored/{name}", record, field, plain, kid)["text"]

    def fact(name, scope, plain=content, kid=OLD_KID):
        content_hash = keyed_hash(kid, K[kid], plain.encode()) if plain else ""
        return {"id": FACT, "scope": scope, "content": text(name, FACT, "content", plain, kid), "content_hash": content_hash}

    facts = [
        ("of_a_repo", "rewrite", fact("fact/1", a_repo)),
        ("of_a_project", "rewrite", fact("fact/2", a_project)),
        ("deleted_of_a_repo", "rewrite", fact("fact/3", a_repo, "")),
        ("deleted_of_a_project", "unchanged", fact("fact/4", a_project, "")),
        ("under_the_new_key", "unchanged", fact("fact/5", the_repo, kid=KID)),
        ("of_a_repo_no_key_names", "unnamed_repo", fact("fact/6", unnamed)),
        ("under_a_key_not_held", "unavailable_kid", {**fact("fact/7", everywhere), "content": under_lost(fact("fact/7", everywhere)["content"])}),
        ("of_a_repo_under_a_key_not_held", "unavailable_kid", fact("fact/8", {**a_repo, "repo": under_lost(a_repo["repo"])})),
        ("of_another_id", "auth_failed", {**fact("fact/9", everywhere), "id": OTHER_FACT}),
        ("not_sealed", "malformed", {**fact("fact/10", everywhere), "content": content}),
    ]

    def skill(name, scope, plain_files, kid=OLD_KID, version=2):
        record, files = skill_record(scope, "deploy", version), {}
        for i, (path, data) in enumerate(plain_files):
            path = text(f"{name}/{i}/path", record, "path", path, kid)
            files[path] = text(f"{name}/{i}/file", record, f"file:{path}", data, kid)
        content_hash = skill_hash(kid, K[kid], plain_files) if plain_files else ""
        return {"scope": scope, "skill": "deploy", "version": version, "files": files, "content_hash": content_hash}

    plain_files = [("SKILL.md", b"# deploy\n"), ("reference/.gitkeep", b"")]
    skills = [
        ("of_a_repo", "rewrite", skill("skill/1", a_repo, plain_files)),
        ("of_a_host", "rewrite", skill("skill/2", scope_of("host", HOST), plain_files)),
        ("deleted_of_a_repo", "rewrite", skill("skill/3", a_repo, [])),
        ("deleted_of_a_project", "unchanged", skill("skill/4", a_project, [])),
        ("under_the_new_key", "unchanged", skill("skill/5", the_repo, plain_files, KID)),
        ("of_a_repo_no_key_names", "unnamed_repo", skill("skill/6", unnamed, plain_files)),
        ("of_another_version", "auth_failed", {**skill("skill/7", everywhere, plain_files), "version": 3}),
    ]

    def vault(name, scope, summary, contents, vault_id=VAULT, summary_kid=OLD_KID):
        """`contents`: (entry_no, version, text, kid)."""
        entries = [
            {"entry_no": n, "version": v, "content": text(f"{name}/{n}/{v}", vault_id, "content", c, kid)} for n, v, c, kid in contents
        ]
        return {"id": vault_id, "scope": scope, "summary": text(f"{name}/summary", vault_id, "summary", summary, summary_kid), "entries": entries}

    history = [(1, 1, "First: update the Station.", OLD_KID), (2, 1, "Then the hosts.", OLD_KID), (1, 2, "First: the Station and the apps.", OLD_KID)]
    vaults = [
        ("of_a_repo", "rewrite", vault("vault/1", a_repo, "Release notes", history)),
        ("of_a_project", "rewrite", vault("vault/2", a_project, "Release notes", history)),
        # A call before this one was the last that went through, or a host
        # wrote since: what is under the new key already isn't sent again.
        ("in_part_under_the_new_key", "rewrite", vault("vault/3", the_repo, "Release notes", [*history[:2], (1, 2, "New.", KID)], summary_kid=KID)),
        ("with_only_its_summary_left", "rewrite", vault("vault/4", everywhere, "Release notes", [(1, 1, "New.", KID)])),
        ("without_a_summary", "rewrite", vault("vault/5", everywhere, "", history)),
        ("the_directory_of_repo_names", "rewrite", vault("vault/6", everywhere, DIRECTORY, [(1, 1, repo_keys[0], OLD_KID), (2, 1, ATEM_LABEL, KID)], REPOS_VAULT)),
        ("under_the_new_key", "unchanged", vault("vault/7", the_repo, "Release notes", [(1, 1, "New.", KID)], summary_kid=KID)),
        ("of_a_repo_no_key_names", "unnamed_repo", vault("vault/8", unnamed, "Release notes", history)),
        ("of_another_id", "auth_failed", {**vault("vault/9", everywhere, "", history), "id": OTHER_VAULT}),
        # The key changed again before the vault was all under OLD_KID.
        ("of_a_repo_hashed_under_an_older_key", "rewrite", vault("vault/10", oldest_repo, "Release notes", history)),
        ("with_entries_under_two_older_keys", "rewrite", vault("vault/11", a_repo, "Release notes", [(1, 1, "First: the apps.", OLDEST_KID), *history[1:]])),
    ]
    cases = {"fact": facts, "skill": skills, "vault": vaults}
    return {
        "kids": HELD_KIDS,
        "repo_keys": repo_keys,
        **{f"{kind}s": [resealed(kind, name, gives, row, repo_keys) for name, gives, row in rows] for kind, rows in cases.items()},
    }


def make(out):
    known_answers(out)
    a_hash = keyed_hash(KID, KEY, ATEM.encode())
    hash_hex = a_hash.rsplit(".", 1)[1]

    scopes = [
        {"name": "global", "scope": scope_of("global")},
        {"name": "a_host", "scope": scope_of("host", HOST)},
        {"name": "a_project", "scope": scope_of("project", PROJECT)},
        {"name": "a_repo", "scope": repo_scope(KID, KEY, ATEM), "repo_key": ATEM},
    ]
    for c in scopes:
        read_scope(c["scope"])
    scopes_refused = []
    for name, kind, fields in [
        ("no_scope", "", {}),
        ("a_scope_the_table_doesnt_have", "machine", {}),
        ("a_capital", "Global", {}),
        ("global_with_a_host", "global", {"host": HOST}),
        ("global_with_a_project", "global", {"project": PROJECT}),
        ("global_with_a_repo", "global", {"repo": a_hash}),
        ("a_host_scope_with_no_host", "host", {}),
        ("a_host_that_isnt_an_atem_id", "host", {"host": "Genie_1"}),
        ("a_host_of_129_bytes", "host", {"host": "g" * 129}),
        ("a_host_and_a_project", "host", {"host": HOST, "project": PROJECT}),
        ("a_host_scope_with_only_a_project", "host", {"project": PROJECT}),
        ("a_project_scope_with_no_project", "project", {}),
        ("a_project_by_its_address", "project", {"project": "truck-genie"}),
        ("a_project_in_capitals", "project", {"project": PROJECT.upper()}),
        ("a_project_and_a_repo", "project", {"project": PROJECT, "repo": a_hash}),
        ("a_repo_scope_with_no_repo", "repo", {}),
        ("a_repo_by_its_key", "repo", {"repo": ATEM}),
        ("a_repo_hash_with_no_kid", "repo", {"repo": f"h1..{hash_hex}"}),
        ("a_repo_hash_of_63_characters", "repo", {"repo": a_hash[:-1]}),
        ("a_repo_hash_in_capitals", "repo", {"repo": f"h1.{KID}.{hash_hex.upper()}"}),
        ("a_repo_and_a_host", "repo", {"repo": a_hash, "host": HOST}),
    ]:
        fields = {**scope_of("global"), "scope": kind, **fields}
        refused_as("bad_row", name, read_scope, fields)
        scopes_refused.append({"name": name, "scope": fields})
    # What is no repo key names no repo scope.
    repo_keys_refused = [
        "",
        "atem",
        "a sentence",
        "local:atem",
        "github.com/Agora-Build/atem",
        "github.com//agora-build/atem",
        "github.com/agora-build/atem.git",
        "github.com:22/agora-build/atem",
        "user:token@github.com/agora-build/atem",
        "git@github.com:agora-build/atem.git",
        "github.com/a b",
        "github.com/a\u200bb",
        a_hash,
    ]
    for repo_key in repo_keys_refused:
        refused_as("bad_row", repo_key, repo_scope, KID, KEY, repo_key)
    # An entry of the directory may have capitals, and nothing else more.
    labels_refused = [text for text in repo_keys_refused if not label_ok(text)] + ["github.com/Agora-Build/atem.GIT"]
    assert len(labels_refused) == len(repo_keys_refused) and not label_ok(labels_refused[-1])

    content = "The Station listens on port 3000 \u2014 d\u00e9ploy\u00e9."
    fact = {"id": FACT, "scope": scopes[3]["scope"], "content": content, "sealed": sealed("fact", FACT, "content", content), "content_hash": keyed_hash(KID, KEY, content.encode())}

    scope, skill_name, version = scopes[2]["scope"], "deploy", 3
    record = skill_record(scope, skill_name, version)
    plain_files = [("SKILL.md", b"# deploy\nRun the checks first.\n"), ("reference/.gitkeep", b"")]
    files = []
    for path, data in plain_files:
        path_seal = sealed(f"skill/{path}/path", record, "path", path)
        file_seal = sealed(f"skill/{path}/file", record, f"file:{path_seal['text']}", data)
        files.append({"path": path, "bytes_hex": data.hex(), "sealed_path": path_seal, "sealed_file": file_seal})
    row = {f["sealed_path"]["text"]: f["sealed_file"]["text"] for f in files}
    main, empty = row
    assert open_skill(KID, KEY, record, row) == plain_files and row[empty] == ""
    skill = {"scope": scope, "skill": skill_name, "version": version, "record": record, "files": files, "content_hash": skill_hash(KID, KEY, plain_files)}

    # A path sealed a second time, with its own file; a file bound to the
    # plain path.
    again = sealed("again/path", record, "path", "SKILL.md")["text"]
    again_file = sealed("again/file", record, f"file:{again}", b"another")["text"]
    to_plain_path = sealed("plain_path/file", record, "file:SKILL.md", plain_files[0][1])["text"]
    not_utf8 = sealed("not_utf8/path", record, "path", b"\xff")["text"]
    skills_refused = []
    for name, code, kid, change, case_files in [
        ("another_version", "auth_failed", KID, {"version": 4}, row),
        ("another_skill", "auth_failed", KID, {"skill": "deploy2"}, row),
        ("another_scope", "auth_failed", KID, {"scope": scope_of("global")}, row),
        ("another_kid", "unavailable_kid", OTHER_KID, {}, row),
        ("a_path_as_its_file", "auth_failed", KID, {}, {main: main}),
        ("a_file_as_its_path", "auth_failed", KID, {}, {row[main]: row[main]}),
        ("another_paths_file", "auth_failed", KID, {}, {again: row[main]}),
        ("a_file_bound_to_the_plain_path", "auth_failed", KID, {}, {main: to_plain_path}),
        ("a_path_that_opens_twice", "bad_row", KID, {}, {**row, again: again_file}),
        ("a_plain_path", "bad_row", KID, {}, {**row, "notes.md": again_file}),
        ("a_plain_file", "bad_row", KID, {}, {main: "# deploy"}),
        ("no_path", "bad_row", KID, {}, {"": ""}),
        ("a_path_that_isnt_utf8", "bad_row", KID, {}, {not_utf8: ""}),
    ]:
        case = {"name": name, "kid": kid, "scope": scope, "skill": skill_name, "version": version, **change, "files": case_files, "code": code}
        refused_as(code, name, open_skill, kid, K[kid], skill_record(case["scope"], case["skill"], case["version"]), case_files)
        skills_refused.append(case)
    skill_seals_refused = []
    for name, paths in [("a_path_twice", ["SKILL.md", "notes.md", "SKILL.md"]), ("no_path", ["SKILL.md", ""])]:
        refused_as("bad_row", name, check_paths, paths)
        skill_seals_refused.append({"name": name, "paths": paths})

    def vault(vault_id, summary, contents):
        entries = [sealed(f"{vault_id}/{i}", vault_id, "content", c) for i, c in enumerate(contents)]
        return {
            "id": vault_id,
            "summary": {"plain": summary, "sealed": sealed(f"{vault_id}/summary", vault_id, "summary", summary)},
            "entries": [{"plain": c, "sealed": entry} for c, entry in zip(contents, entries)],
        }

    notes = vault(VAULT, "Release notes, v0.20.0", ["First: update the Station.", "Then the apps \u2192 the hosts."])
    summary, first = notes["summary"]["sealed"]["text"], notes["entries"][0]["sealed"]["text"]
    labels = [ATEM_LABEL, "gitlab.example/tools/build"]
    directory = vault(REPOS_VAULT, DIRECTORY, labels)
    assert all(map(label_ok, labels)) and ascii_lower(ATEM_LABEL) == ATEM
    texts = [e["sealed"]["text"] for e in directory["entries"]] + [
        # The same repo again is no second one: whichever comes first, the
        # label with capitals is the one read.
        sealed("directory/again", REPOS_VAULT, "content", ATEM)["text"],
        sealed("directory/spelled", REPOS_VAULT, "content", "gitlab.example/Tools/build")["text"],
        sealed("directory/not_a_key", REPOS_VAULT, "content", "local:atem")["text"],
        sealed("directory/another_kid", REPOS_VAULT, "content", ATEM, OTHER_KID)["text"],
        directory["summary"]["sealed"]["text"],
        "",
    ]
    names, skipped = read_directory(KID, KEY, REPOS_VAULT, texts)
    assert sorted(names.values()) == [ATEM_LABEL, "gitlab.example/Tools/build"] and skipped == 4
    directory["read"] = {"entries": texts, "names": [{"repo": h, "name": names[h]} for h in sorted(names)], "skipped": skipped}

    texts_refused = []
    for name, row_kind, code, kid, record, text in [
        ("a_fact_of_another_id", "fact", "auth_failed", KID, OTHER_FACT, fact["sealed"]["text"]),
        ("a_fact_under_another_kid", "fact", "unavailable_kid", OTHER_KID, FACT, fact["sealed"]["text"]),
        ("a_fact_not_sealed", "fact", "malformed", KID, FACT, "plain text"),
        ("a_fact_that_isnt_utf8", "fact", "bad_row", KID, FACT, sealed("not_utf8/fact", FACT, "content", b"\xff")["text"]),
        ("a_summary_of_another_vault", "summary", "auth_failed", KID, OTHER_VAULT, summary),
        ("an_entry_as_the_summary", "summary", "auth_failed", KID, VAULT, first),
        ("a_summary_under_another_kid", "summary", "unavailable_kid", OTHER_KID, VAULT, summary),
        ("an_entry_of_another_vault", "entry", "auth_failed", KID, OTHER_VAULT, first),
        ("the_summary_as_an_entry", "entry", "auth_failed", KID, VAULT, summary),
        ("an_entry_under_another_kid", "entry", "unavailable_kid", OTHER_KID, VAULT, first),
    ]:
        field = "summary" if row_kind == "summary" else "content"
        refused_as(code, name, open_text, kid, K[kid], record, field, text)
        texts_refused.append({"name": name, "row": row_kind, "kid": kid, "id": record, "text": text, "code": code})

    return {
        "comment": "Memory, skill and vault rows (designs/memory-and-vault-scopes.md). Made by scripts/gen-row-vectors.py. Every key is a test key, never a real one. Each sealed text is written out with its record, field, plain bytes and nonce. What names no kid is under `inputs.kid`; what is refused with no code given is refused `bad_row`. `reseal` holds stored rows sealed again under `inputs.kid` by an app that holds the keys of `kids`: a `rewrite`'s `body` carries its sealed texts under fixed nonces, so compare what they open to.",
        "inputs": {
            "keys_note": "SHA-256(enc([\"atem-r9-test-key\", label])), as keys/keys-v1.json publishes them",
            "k": {kid: {"label": K_LABELS[kid], "secret": K[kid].hex()} for kid in (KID, OTHER_KID, OLDEST_KID)},
            "kid": KID,
        },
        "scopes": scopes,
        "scopes_refused": scopes_refused,
        "repo_keys_refused": repo_keys_refused,
        "labels_refused": labels_refused,
        "fact": fact,
        "skill": skill,
        "skills_refused": skills_refused,
        "skill_seals_refused": skill_seals_refused,
        "vault": notes,
        "directory": directory,
        "texts_refused": texts_refused,
        "reseal": reseal_cases(),
    }


def main(argv):
    check = "--check" in argv
    paths = [a for a in argv if a != "--check"]
    if len(paths) != 1:
        print(__doc__)
        return 2
    text = json.dumps(make(paths[0]), indent=2, ensure_ascii=False) + "\n"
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
