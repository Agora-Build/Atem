#!/usr/bin/env python3
"""Independent check of the r9 vectors (session-v1 R9.12).

Recomputes and verifies, with Python's standard library and the
`cryptography` package only (no code of this repository), the cryptographic
values `crates/atem-client` computed for the r9 vector files: canonical
JSON (RFC 8785 for the subset the vectors use: objects, arrays, strings,
integers, booleans), `enc` (a 4-byte big-endian length before every field),
hashes, key derivations, every Ed25519 and P-256 signature (P-256 as
64-byte r||s, low S required), a host's `enc_sig` included, and the sealed
parts of the push hints and of the envelopes and results between hosts
(RFC 9180 base mode, written here: opened, and sealed again from the
ephemeral to the same bytes).

It derives the device list's verdicts with a verifier of version 3 written
here (`DeviceList`, from R9.2 to R9.5 and designs/groups.md), which the
checkers of the control records, of the host and native envelopes and of
the re-signed copies read their lists with too. On
`r9-vectors-membership-log`: every entry's verdict (valid with the state
the list derives after it, deferred on a pending record, held with its
unknown action, or refused with its reason) over the fourteen actions; a
group's rules among them (designs/groups.md §2: `group_set` and
`group_remove`, the group's id, name, address and hosts, its
`messaging` and `repos_hash`, an id removed never set again), a host's
machine proof on its `add_host` (§1: `secure_enclave`, `tpm2` or
`fingerprint`), a service scope's group ids (§7), and the hold (§8: an
entry of an action the verifier doesn't know, by a manager in effect at
the head, holds the list there); and the address an app gives each named
group (`addresses`). On `r9-vectors-required-verifier`: the device
check's requirement for each unsigned entry body, or its refusal
(designs/groups.md §9). On
`r9-vectors-held-tail` (a pairing's list held behind a pending
`recovery_add`, #234 item 2), every chain's stop, held tail's
verdict, decision and preview head, refusal and carriage outcome, with a
model of R9.5's standing written here (`HeldModel`), and each hello
refusal's next step (a waiting host's `busy` naming the recovery, a held
host's naming the unknown action). On `r9-vectors-host-route`, the relay
replies and `service_suspended` notices, read with readers written here
from R9.7b and the delegated host-work design III.5, and its `removed`
section, a removed host's proof (designs/groups.md section 10), every
verdict derived by a model written here. On
`r9-vectors-host-envelope`, every check's verdict and reason from the
bytes, the device list and the receiver (II.4.2's checks 1 to 6 and
II.4.4's, written here from host-work-v1 §11.5; two hosts exchange mail
only while a live group with `messaging` on lists both,
designs/groups.md §6). And
`r9-vectors-native-envelope`, a native member's sealed object for a host's
native mailbox (designs/offline-tasks.md §1, host-work-v1 §11.5 "Native
envelopes"), whose every check's verdict, reason and device, every claim,
every `native_standing` and every `native_recipient` it derives from the
bytes and the replayed device list (P-256 and Ed25519 senders), and
`r9-vectors-mailbox-calls`, whose refusal codes and scenario outcomes,
answers and states it derives with readers and a model of the Station's
mailbox written here from host-work-v1 §11.5 ("The mailbox calls"), not
from the shared core's reference mailbox (natives' mailboxes too, from
designs/offline-tasks.md §2: natives' puts, each forbidden cause, their
quotas with the reserve within each limit, `heads.native_mailbox`, and the
Station's put check on a replayed device list), and
`r9-vectors-verifier-report`, whose every challenge reading, report code
(in the agreed order) or verified fields, builder outcome and request
finish it derives from that file's rules (session-v1 R9.2, Astation #101),
and `r9-vectors-signer-report`, the same for a native manager's signer
report, its exported records read with a control-record reader written
here and its set hashes recomputed from the journal's bodies (host-work-v1
§11.1 "The signer report", Astation #114), and
`r9-vectors-station-binding`, the same for a native manager's Station
binding proof (delegated host-work III.5 (b); its orders Atem's proposal,
#120 comment 7207827118, agreed with Astation, Atem #210 comment
7209922243), Astation's three posted examples included (their digests and
both signatures), and `r9-vectors-resigned-copy`, whose every copy check's
code and detail, or copy, it derives from the bytes (host-work-v1 §11.1
condition (c), Astation #114), each record's parse and verify_control
verdict derived on each of the file's chains. And
`r9-vectors-host-work-control` (delegated host-work I.5.3 to I.5.5; a
control record names a service, never a host): each record's parse, read
or refused with its code, and its verify_control verdict on each of its
chains (valid with its signer, pending or refused with its reason); each
sequence step's verification on the step's list, the bound and O1's
signed-time rule; and, from host-work-v1 §11.1 ("Resets"), the snapshot
checker's answers and the stops in force of its `snapshots`, from those
derived verdicts. The other per-effect results of its sequences, and the
other files' `expect` and each `reason`, are checked by the Rust runner
(`crates/atem-client/tests/vectors.rs`) and the binding suites.
It also recomputes every Station report id of the acknowledgment fixtures
(`r9-control-ack-*`, host-work-v1 §11.4): the known answers of the
reference ledger's `report_id`, and derives their `expect_counts` (the
ledger's counts) and their reports (every report each step makes, in
order, a final's `not_before` included, what the Station sends at each
`expect_report`, and each `expect_start`: a revocation's start from the
own revoke's `revoked_at_ms` or `issued_at`, lowered by every learned
date) from the steps; and, from host-work-v1 §4 and §11.2 and
designs/messages-and-tasks.md §4.2, the verdicts of
`host-work/requests-v1`'s requests that name a task, of its `item` and
`reply` results and of its `answers` correlation; its
`rollback_refusals`, the contract texts of a `work_interrupt` refused for
its `rollback` part (host-work-v1 §11.2; #120 7808168877), each with the
prefix reader's verdict; and of agent workspaces'
(`host.workspaces`, designs/agent-workspaces.md §4): `host_launch` with its
required `workspace`, `workspace_list`, `workspace_browse` and
`workspace_delete`, their `workspaces`, `browse` and `workspace_deleted`
results, a launch's status with a failed launch's `detail`, and their
correlation; and of agent sign-in modes and models (`host.agent_options`,
designs/agent-auth.md §3, §4): `host_launch`'s optional `auth` and `model`,
`host_agent_options`, `host_launch_report` and `host_launch_sign_in`, their
`agent_options` and `launch_report` results, and their correlation; and
whether a host listing a welcome's features takes each of its `gates`
(each op's feature and each gated form's own, `work_interrupt`'s
`rollback` among them). And host-work/items-v1 (designs/messages-and-tasks.md,
v0.20.0's items): the statuses' table, every reason beside its status, and
every item, receipt, address, target, request, activity entry, result,
correlation and `activity_changed`, each verdict and each refused case's
`why` derived here from the document's rules; and host-work/schedules-v1
(§16 there) in the same way: every schedule, request, result, correlation
and `schedule_changed`; and r9-vectors-push-hint's
`astation_message` entries (§4.3), every verdict derived here as for the
task hints. And
session/descriptors-v1 (session-v1 §4): each descriptor refused, or its
optional fields as a client reads them (`model`, `models`, `sign_in`, and
`last_message`, feature `session.last_message`), a value the reader doesn't
know read as absent. And session/submit-v1 (session-v1 §6, feature
`chat.queue`): a submit's `deliver`, a string, `queue` the only mode a host
takes (any other value refused), never in the payload digest, refused beside
a kind other than `prompt`; and a prompt's `files`, a list of strings in its
payload and digest, 1 to 10 different UUID v4s; and a `!` command's
`command`, two strings in them too, with the first rule its submit breaks.
And session/files-v1
(session-v1 §6 "Files"): the field a described file breaks, the name a disk
name is sent under, and which of the files' messages decode. And
session/approvals-v1 (session-v1 §6a): each approval's card with questions or
a plan, read or refused with the field that breaks its rule; what keeps an
answer from fitting its question; which payloads decode; and which of them fit
the card they name. And
session/load-v1 (session-v1 R9.18): the `load` messages that read, and of
each other one the field that breaks its rule. And
session/commands-v1 (session-v1 R9.19): each command statement read,
verified over the credentials vectors' device list, or refused by the
reader, the builder or the host; a `!` command's statement against the submit
it came with; each command's text with what keeps it from being run; whether a
prompt is a `!` command; each statement's age; and `host.commands`' messages read, or
refused with the field that breaks its rule. And
session/identity-v1 (designs/atem-identity.md, owner decision 2026-12-16):
the `atem_id` rule (ASCII only) and the `display_name` rule (NFC, trimmed,
1-64 scalar values, no Cc, Cf (but ZWNJ, ZWJ and tag characters), Zl, Zp
or Co), each case's verdict derived
here, and the r9 welcome's optional `display_name` read by that rule
(`r9-vectors-delegated-wire`). And K rotation v2 (e2e-encryption.md "K
rotation v2 (#234)"): r9-vectors-push-hint's `key_needed` entries, every
verdict derived here as for the unlock hints (as for its `cred_requested`
entries, designs/credentials.md "Requests"), and keys/keys-v1.json's
`host.keys` messages read by readers written here (not the generator's),
and each statement and grant checked against what its own fields and the
file's keys say (its signature, by its named signer or why not; a grant's
seal opened with the host's device key, or why not), its migration
reports' proofs and checks. Its judgements and books are the generator's
model; the core's runners match them.

Usage: python3 -I scripts/check-r9-vectors.py designs/protocol/fixtures

Prints one line per case and exits non-zero on any mismatch. Each vectors
file has its own checker in CHECKERS; a file without one isn't checked here
yet (`crates/atem-client/tests/vectors.rs` runs every file or names its
runner).
"""

import base64
import copy
import hashlib
import hmac
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
ED25519_P = 2**255 - 19
MAX_BODY_BYTES = 4096


# ------------------------------------------------------------------ encoding


class NotStrict(ValueError):
    pass


class Refused(Exception):
    """A reader's refusal, with the code it gives."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise NotStrict(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_float(text):
    raise NotStrict(f"not an integer: {text}")


def _no_constant(text):
    raise NotStrict(f"not JSON: {text}")


def load_strict(path):
    """Strict I-JSON: no duplicate keys, integers only, no NaN/Infinity."""
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_duplicates,
        parse_float=_no_float,
        parse_constant=_no_constant,
    )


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
    """RFC 8785 for objects, arrays, strings, integers and booleans; `null`
    and non-integers are refused (strict I-JSON, R9.1)."""
    if value is None:
        raise NotStrict("null")
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise NotStrict(f"integer out of range: {value}")
        return str(value)
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise NotStrict(f"not in the canonical domain: {type(value).__name__}")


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


def b64u_decode(text):
    """Base64url without padding, strictly (R9.1)."""
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError(f"not base64url: {text!r}")
    if len(text) % 4 == 1:
        raise ValueError(f"bad base64url length: {text!r}")
    import base64

    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != text:
        raise ValueError(f"non-canonical base64url: {text!r}")
    return raw


def unhex(text):
    if not re.fullmatch(r"(?:[0-9a-f]{2})*", text):
        raise ValueError(f"not lowercase hex: {text!r}")
    return bytes.fromhex(text)


# ---------------------------------------------------------------------- keys


def ed25519_public(seed):
    return (
        ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def x25519_public(secret):
    return (
        x25519.X25519PrivateKey.from_private_bytes(secret)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def p256_public(secret):
    key = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def ed25519_to_x25519(public):
    """The Montgomery u of an Edwards point: u = (1 + y) / (1 - y) mod p."""
    y = int.from_bytes(public, "little") & ((1 << 255) - 1)
    u = (1 + y) * pow((1 - y) % ED25519_P, ED25519_P - 2, ED25519_P) % ED25519_P
    return u.to_bytes(32, "little")


def hkdf32(ikm, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(ikm)


def test_key(label):
    """secret = SHA-256(enc(["atem-r9-test-key", label])) (schema.md)."""
    return sha256(enc(["atem-r9-test-key", label]))


def enc_kid(public):
    """R9.9's enc_kid: the first 8 bytes of SHA-256(enc(["atem-enc-kid-v1", pub]))."""
    return sha256(enc(["atem-enc-kid-v1", public]))[:8].hex()


def verify(alg, public, signature, message):
    """True when the signature verifies (P-256: 64-byte r||s, low S only)."""
    if alg == "ed25519":
        if len(public) != 32 or len(signature) != 64:
            return False
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        except InvalidSignature:
            return False
    if alg == "p256":
        if len(public) != 65 or len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not (0 < r < P256_N and 0 < s <= P256_N // 2):
            return False
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)
        try:
            key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
    raise ValueError(f"no signatures with {alg}")


# -------------------------------------------------------------------- report


class Report:
    def __init__(self):
        self.cases = 0
        self.failures = 0

    def case(self, file, name):
        return Case(self, file, name)


class Case:
    """One line of output: what was checked, or what didn't match."""

    def __init__(self, report, file, name):
        self.report, self.file, self.name = report, file, name
        self.done, self.bad = [], []

    def check(self, ok, what, why=""):
        if ok:
            self.done.append(what)
        else:
            self.bad.append(f"{what}{': ' + why if why else ''}")
        return ok

    def equal(self, got, want, what):
        return self.check(got == want, what, f"got {got!r}, want {want!r}")

    def fail(self, why):
        self.bad.append(why)

    def __enter__(self):
        return self

    def __exit__(self, kind, error, _tb):
        if error is not None:
            self.bad.append(f"{kind.__name__}: {error}")
        self.report.cases += 1
        if self.bad:
            self.report.failures += 1
            print(f"FAIL {self.file} {self.name}: " + "; ".join(self.bad))
        else:
            print(f"ok   {self.file} {self.name}: " + ", ".join(self.done))
        return True


# --------------------------------------------------------- r9-vectors-keys

# The published labels (schema.md): `<name>/<part>` -> label.
KEY_LABELS = {
    "dev-evil/auth": "dev-evil auth",
    "dev-evil/enc": "dev-evil enc",
    "dev-ipad/auth": "dev-ipad auth",
    "dev-ipad/enc": "dev-ipad enc",
    "dev-mac/auth": "dev-mac auth",
    "dev-mac/enc": "dev-mac enc",
    "dev-newmac/auth": "dev-newmac auth",
    "dev-newmac/enc": "dev-newmac enc",
    "dev-phone/auth": "dev-phone auth",
    "dev-phone/enc": "dev-phone enc",
    "host-a/host_key": "host-a host_channel_key",
    "host-evil/host_key": "host-evil host_key",
    "svc-discord/auth": "svc-discord auth",
    # The control vectors' second service (their own chain enrols it).
    "svc-other/auth": "svc-other auth",
    "browser/": "browser key",
    "K-gen-3/": "K-gen-3",
    "K-evil/": "K-evil",
    "not-recovery/": "not the recovery key",
    # The verifier-report vectors' Ed25519 native (R9.2).
    "dev-desk/auth": "dev-desk auth",
    "dev-desk/enc": "dev-desk enc",
    "recovery/R": "recovery kit R",
    "recovery-2/R": "recovery-kit-2",
    # Hosts' later generations, a second host and the host encryption keys.
    "host-a-enc-1/enc": "host-a host_enc_key 1",
    "host-a-enc-2/enc": "host-a host_enc_key 2",
    "host-a-enc-3/enc": "host-a host_enc_key 3",
    "host-a-gen-2/host_key": "host-a host_channel_key gen 2",
    "host-a-gen-3/host_key": "host-a host_channel_key gen 3",
    "host-b/host_key": "host-b host_channel_key",
    "host-b-enc-1/enc": "host-b host_enc_key 1",
    "host-b-enc-2/enc": "host-b host_enc_key 2",
    "host-b-gen-2/host_key": "host-b host_channel_key gen 2",
}


class Keys:
    """The test keys by name and part, and every public key by its bytes."""

    def __init__(self, keys):
        self.keys = keys
        self.by_public = {}
        for name, entry in keys.items():
            if name == "note":
                continue
            for part in ("auth", "enc", "host_key"):
                if part in entry:
                    self.by_public[unhex(entry[part]["pub_hex"])] = f"{name}/{part}"
            if "pub_hex" in entry:
                self.by_public[unhex(entry["pub_hex"])] = f"{name}/"
            if "sign_pub_hex" in entry:
                self.by_public[unhex(entry["sign_pub_hex"])] = f"{name}/sign"

    def public(self, name, part):
        entry = self.keys[name]
        if part == "sign":
            return unhex(entry["sign_pub_hex"])
        return unhex(entry[part]["pub_hex"])

    def name_of(self, public):
        return self.by_public.get(public)


def check_keys(file, data, report, context):
    keys = data["keys"]
    context["keys"] = Keys(keys)
    labels = dict(KEY_LABELS)
    for name, entry in keys.items():
        if name == "note":
            continue
        with report.case(file, name) as case:
            if "R_hex" in entry:
                r = unhex(entry["R_hex"])
                seed = hkdf32(r, "atem-recovery-sign-v1")
                case.equal(seed.hex(), entry["sign_seed_hex"], "sign_seed = HKDF(R)")
                case.equal(ed25519_public(seed).hex(), entry["sign_pub_hex"], "recovery key")
                x_secret = hashlib.sha512(seed).digest()[:32]
                case.equal(x_secret.hex(), entry["x25519_secret_hex"], "X25519 secret")
                case.equal(x25519_public(x_secret).hex(), entry["x25519_pub_hex"], "X25519 public")
                case.equal(
                    ed25519_to_x25519(unhex(entry["sign_pub_hex"])).hex(),
                    entry["x25519_pub_hex"],
                    "Montgomery form of the recovery key",
                )
                genesis = context.get("genesis_hash")
                if genesis is not None:
                    tag = hmac.new(
                        hkdf32(r, "atem-recovery-kit-tag-v1"),
                        enc(["atem-recovery-kit-v2", "acct-test-1", genesis]),
                        hashlib.sha256,
                    ).digest()[:16]
                    case.equal(tag.hex(), entry["kit_tag_hex"], "kit_tag")
                label = labels.get(f"{name}/R")
                if label is not None:
                    case.equal(test_key(label).hex(), entry["R_hex"], f"R from label {label!r}")
                continue
            parts = [(p, entry[p]) for p in ("auth", "enc", "host_key") if p in entry]
            if "secret_hex" in entry:
                parts.append(("", entry))
            case.check(bool(parts), "has a key")
            for part, key in parts:
                secret = unhex(key["secret_hex"])
                alg = key.get("alg", "x25519" if part == "enc" else None)
                if alg == "p256":
                    case.equal(p256_public(secret).hex(), key["pub_hex"], f"{part or name} p256 public")
                elif alg == "ed25519":
                    case.equal(ed25519_public(secret).hex(), key["pub_hex"], f"{part or name} ed25519 public")
                elif alg == "x25519":
                    case.equal(x25519_public(secret).hex(), key["pub_hex"], f"{part} x25519 public")
                else:
                    case.equal(len(key.get("kid", "")), 8, "an account key K: an 8-character kid")
                label = labels.get(f"{name}/{part}")
                if label is not None:
                    case.equal(test_key(label).hex(), key["secret_hex"], f"secret from label {label!r}")
                    note = entry.get("note", "")
                    if "label" in note:
                        case.check(f'"{label}"' in note, "label published in its note")


# ----------------------------------------------- r9-vectors-membership-log

# Arrays of signed entries (R9.2 "Arrays"): set paths (sorted by bytes, no
# duplicates) and sequence paths (no duplicates, never reordered).
SET_PATHS = {
    ("member", "roles"),
    ("roles",),
    ("member", "scope", "hosts"),
    ("member", "scope", "groups"),
    ("member", "scope", "sessions"),
    ("member", "scope", "ops"),
    ("scope", "hosts"),
    ("scope", "groups"),
    ("scope", "sessions"),
    ("scope", "ops"),
    ("group", "hosts"),
}
SEQUENCE_PATHS = {("k_backup", "kids")}
MAX_BACKUP_KIDS = 8

# A verifier of version 3 (R9.2 "How a verifier reports itself",
# designs/groups.md §8): the fields every entry has, and each action it
# knows with the fields of its own.
VERIFIER_VERSION = 3
ENTRY_FIELDS = ("type", "v", "account_id", "genesis_hash", "seq", "prev_hash", "action", "signer", "signed_at")
ACTION_FIELDS = {
    "genesis": ("member", "recovery_key"),
    "add": ("member",),
    "recovery_add": ("member",),
    "remove": ("device_id",),
    "set_roles": ("device_id", "roles", "scope", "expires_at"),
    "add_host": ("host",),
    "remove_host": ("host_id",),
    "host_enc_key": ("host_id", "host_trust_gen", "enc_key", "enc_sig", "retire_previous"),
    "set_recovery_key": ("recovery_key", "kit"),
    "recovery_approve": ("target",),
    "recovery_veto": ("target",),
    "k_backup": ("k_backup",),
    "group_set": ("group",),
    "group_remove": ("group_id",),
}
KNOWN_ACTIONS = sorted(ACTION_FIELDS, key=str.encode)
VERIFIER_ACTION = r"[a-z][a-z0-9_]{0,31}"

ENTRY_ID = r"[A-Za-z0-9._:-]{1,128}"
ENTRY_KID = r"[A-Za-z0-9._:-]{1,64}"
ENTRY_HASH = r"[0-9a-f]{64}"
ENTRY_UUID_V4 = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
ENTRY_SESSION = r"ses-[a-z2-7]{12}"
NATIVE_ROLES = {"control", "manage", "view"}
SCOPE_OPS = ("approval", "interrupt", "launch", "message", "notify", "prompt", "rule_revoke", "stop", "terminal", "view")
SERVICE_MAX_LIFETIME_MS = 90 * 24 * 60 * 60 * 1000
MAX_ENTRIES, MAX_MEMBERS, MAX_HOSTS, MAX_GROUPS = 1024, 256, 64, 64
GROUP_FIELDS = ("id", "name", "address", "hosts", "messaging", "repos_hash")
MAX_GROUP_ADDRESS = 32
RESERVED_ADDRESS = "astation"
ED25519_D = -121665 * pow(121666, -1, ED25519_P) % ED25519_P
ED25519_SQRT_M1 = pow(2, (ED25519_P - 1) // 4, ED25519_P)


def ascii_lower(text):
    return "".join(ch.lower() if ch.isascii() else ch for ch in text)


def entry_nat(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2**53 - 1


def entry_field(obj, name):
    if name not in obj:
        raise Refused("malformed")
    return obj[name]


def entry_str(obj, name):
    value = entry_field(obj, name)
    if not isinstance(value, str):
        raise Refused("malformed")
    return value


def entry_u64(obj, name):
    value = entry_field(obj, name)
    if not entry_nat(value):
        raise Refused("malformed")
    return value


def entry_hex(value):
    if not isinstance(value, str) or re.fullmatch(ENTRY_HASH, value) is None:
        raise Refused("malformed")
    return value


def entry_b64u(value):
    if not isinstance(value, str):
        raise Refused("malformed")
    try:
        return b64u_decode(value)
    except ValueError:
        raise Refused("malformed")


def entry_only(obj, allowed):
    """R9.1: no field a signed body doesn't have."""
    if any(key not in allowed for key in obj):
        raise Refused("unknown_field")


def ed25519_key_ok(public):
    """A point of the curve (RFC 8032 5.1.3, the sign of x aside) that isn't
    of small order."""
    p = ED25519_P
    y = (int.from_bytes(public, "little") & ((1 << 255) - 1)) % p
    x2 = (y * y - 1) * pow(ED25519_D * y * y + 1, -1, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if x * x % p != x2:
        x = x * ED25519_SQRT_M1 % p
    if x * x % p != x2:
        return False
    for _ in range(3):  # 8 P, by three doublings
        shared = ED25519_D * x * x * y * y % p
        x, y = 2 * x * y * pow(1 + shared, -1, p) % p, (y * y + x * x) * pow(1 - shared, -1, p) % p
    return (x, y) != (0, 1)


def entry_key(value, algs):
    """A key object, exactly {alg, pub}, a valid key of its algorithm, and
    the algorithm one its field is pinned to (R9.1)."""
    if not isinstance(value, dict) or len(value) != 2:
        raise Refused("malformed")
    alg, public = value.get("alg"), value.get("pub")
    if not isinstance(alg, str) or not isinstance(public, str) or alg not in ("p256", "ed25519", "x25519"):
        raise Refused("malformed")
    raw = entry_b64u(public)
    if alg == "p256":
        ok = len(raw) == 65 and raw[0] == 4
        if ok:
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
            except ValueError:
                ok = False
    elif alg == "ed25519":
        ok = len(raw) == 32 and ed25519_key_ok(raw)
    else:
        ok = len(raw) == 32
    if not ok:
        raise Refused("bad_key")
    if alg not in algs:
        raise Refused("wrong_alg")
    return {"alg": alg, "pub": public}


def entry_check_value(value, path=()):
    """R9.1 and R9.2 "Arrays" over a body: no `null` anywhere, an array only
    at a set path (strings strictly ascending by bytes) or the sequence path
    (1 to 8 strings, each once)."""
    if value is None:
        raise Refused("malformed")
    if isinstance(value, dict):
        for key in sorted(value):
            entry_check_value(value[key], path + (key,))
    elif isinstance(value, list):
        ok = all(isinstance(item, str) for item in value)
        if ok and path in SET_PATHS:
            raw = [item.encode() for item in value]
            ok = all(a < b for a, b in zip(raw, raw[1:]))
        elif ok and path in SEQUENCE_PATHS:
            ok = 1 <= len(value) <= MAX_BACKUP_KIDS and len(set(value)) == len(value)
        else:
            ok = False
        if not ok:
            raise Refused("array_not_canonical")


def entry_signed(wire):
    """The wire object before its action is read (R9.1, R9.2): {body, sig[,
    kit_sig]}, the signatures base64url, the body an atem-membership-entry
    at v 1 with no null and canonical arrays, its jcs at most 4096 bytes,
    and a kit_sig exactly on a set_recovery_key with kit current. Returns
    (jcs, sig, kit_sig)."""
    if not isinstance(wire, dict) or "body" not in wire:
        raise Refused("malformed")
    sig = entry_b64u(wire.get("sig"))
    body = wire["body"]
    if not isinstance(body, dict) or body.get("type") != "atem-membership-entry":
        raise Refused("malformed")
    if not entry_nat(body.get("v")) or body["v"] != 1:
        raise Refused("malformed")
    entry_check_value(body)
    try:
        text = jcs(body)
    except NotStrict:
        raise Refused("malformed")
    if len(text.encode()) > MAX_BODY_BYTES:
        raise Refused("too_large")
    kit_sig = entry_b64u(wire["kit_sig"]) if "kit_sig" in wire else None
    takes_kit_sig = body.get("action") == "set_recovery_key" and body.get("kit") == "current"
    if takes_kit_sig and kit_sig is None:
        raise Refused("kit_sig_missing")
    if kit_sig is not None and not takes_kit_sig:
        raise Refused("kit_sig_unexpected")
    if any(key not in ("body", "sig", "kit_sig") for key in wire):
        raise Refused("malformed")
    return text, sig, kit_sig


def entry_device_id(value):
    if not isinstance(value, str) or re.fullmatch(ENTRY_ID, value) is None or value == "recovery":
        raise Refused("malformed")
    return value


def entry_native_roles(roles):
    if any(role not in NATIVE_ROLES for role in roles) or "view" not in roles:
        raise Refused("bad_roles")
    return set(roles)


def entry_strings(value):
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise Refused("malformed")
    return value


def entry_scope(value):
    """A service's scope (R9.6, designs/groups.md §7): exactly hosts (1
    to 16 ids), groups? (1 to 64 group ids, each a lowercase UUID v4),
    sessions? (1 to 64 session ids) and ops (of R9.6's ten, with view)."""
    if not isinstance(value, dict):
        raise Refused("bad_scope")
    entry_only(value, ("hosts", "groups", "sessions", "ops"))

    def items(name, most, ok):
        if name not in value:
            return None
        found = value[name]
        if not isinstance(found, list) or not 1 <= len(found) <= most:
            raise Refused("bad_scope")
        if not all(isinstance(item, str) and ok(item) for item in found):
            raise Refused("bad_scope")
        return list(found)

    scope = {
        "hosts": items("hosts", 16, lambda item: re.fullmatch(ENTRY_ID, item) is not None),
        "groups": items("groups", 64, lambda item: re.fullmatch(ENTRY_UUID_V4, item) is not None),
        "sessions": items("sessions", 64, lambda item: re.fullmatch(ENTRY_SESSION, item) is not None),
        "ops": items("ops", len(SCOPE_OPS), lambda item: item in SCOPE_OPS),
    }
    if scope["hosts"] is None or scope["ops"] is None or "view" not in scope["ops"]:
        raise Refused("bad_scope")
    return scope


def entry_service_expiry(signed_at, expires_at):
    if expires_at > signed_at + SERVICE_MAX_LIFETIME_MS:
        raise Refused("service_expiry")


def entry_member(value, signed_at):
    if not isinstance(value, dict):
        raise Refused("malformed")
    member = {
        "device_id": entry_device_id(entry_field(value, "device_id")),
        "key": entry_key(entry_field(value, "auth_key"), ("p256", "ed25519")),
    }
    roles = entry_strings(entry_field(value, "roles"))
    kind = entry_str(value, "kind")
    if kind == "native":
        entry_only(value, ("device_id", "kind", "auth_key", "enc_key", "roles"))
        member["enc_key"] = entry_key(entry_field(value, "enc_key"), ("x25519",))
        member.update(native=True, roles=entry_native_roles(roles))
    elif kind == "service":
        entry_only(value, ("device_id", "kind", "auth_key", "roles", "scope", "expires_at"))
        if roles != ["service"]:
            raise Refused("bad_roles")
        expires_at = entry_u64(value, "expires_at")
        entry_service_expiry(signed_at, expires_at)
        member.update(native=False, roles=set(), scope=entry_scope(entry_field(value, "scope")), expires_at=expires_at)
    else:
        raise Refused("malformed")
    return member


def entry_machine(value):
    """A host's machine proof (designs/groups.md §1): {kind: secure_enclave
    | tpm2, key} with a P-256 key, or {kind: fingerprint, value} with 64
    lowercase hex characters; exactly the members of its kind."""
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        raise Refused("malformed")
    if value["kind"] in ("secure_enclave", "tpm2"):
        entry_only(value, ("kind", "key"))
        return {"kind": value["kind"], "key": entry_key(entry_field(value, "key"), ("p256",))}
    if value["kind"] == "fingerprint":
        entry_only(value, ("kind", "value"))
        return {"kind": "fingerprint", "value": entry_hex(entry_field(value, "value"))}
    raise Refused("malformed")


def group_name_ok(name):
    """1 to 256 bytes of UTF-8 with no control character (U+0000 to U+001F,
    U+007F to U+009F)."""
    return 1 <= len(name.encode()) <= 256 and not any(ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in name)


def group_address_ok(address):
    """1 to 32 of [A-Za-z0-9-], and not `astation` in any ASCII case."""
    return re.fullmatch(r"[A-Za-z0-9-]{1,32}", address) is not None and ascii_lower(address) != RESERVED_ADDRESS


def group_address(name, taken):
    """The address an app gives a group named `name` beside the live
    groups' addresses `taken` (designs/groups.md §2; Atem's proposal for
    how): the name's ASCII letters and digits as written, every other run of
    characters one `-`, none at either end, cut to 32 characters; `group`
    when nothing is left; when that is taken, ignoring ASCII case, or is
    `astation`, the first free of `<address>-2`, `<address>-3`, ..., the
    address cut so that each stays within 32."""
    cut = lambda text, most: text[:most].rstrip("-")
    taken = {ascii_lower(address) for address in taken} | {RESERVED_ADDRESS}
    base = ""
    for ch in name:
        if ch.isascii() and ch.isalnum():
            base += ch
        elif base and not base.endswith("-"):
            base += "-"
    base = cut(base, MAX_GROUP_ADDRESS) or "group"
    if ascii_lower(base) not in taken:
        return base
    n = 2
    while ascii_lower(cut(base, MAX_GROUP_ADDRESS - len(f"-{n}")) + f"-{n}") in taken:
        n += 1
    return cut(base, MAX_GROUP_ADDRESS - len(f"-{n}")) + f"-{n}"


def entry_group(value):
    """A group_set's group by designs/groups.md §2's table: exactly its
    six fields (another is unknown_field), anything else bad_group."""
    if not isinstance(value, dict):
        raise Refused("bad_group")
    entry_only(value, GROUP_FIELDS)

    def text(name, ok):
        found = value.get(name)
        if not isinstance(found, str) or not ok(found):
            raise Refused("bad_group")
        return found

    group = {
        "id": text("id", lambda t: re.fullmatch(ENTRY_UUID_V4, t) is not None),
        "name": text("name", group_name_ok),
        "address": text("address", group_address_ok),
    }
    hosts = value.get("hosts")
    if not isinstance(hosts, list) or len(hosts) > 64:
        raise Refused("bad_group")
    if not all(isinstance(host, str) and re.fullmatch(ENTRY_ID, host) is not None for host in hosts):
        raise Refused("bad_group")
    if not isinstance(value.get("messaging"), bool):
        raise Refused("bad_group")
    group.update(hosts=list(hosts), messaging=value["messaging"])
    if "repos_hash" in value:
        if not isinstance(value["repos_hash"], str) or re.fullmatch(ENTRY_HASH, value["repos_hash"]) is None:
            raise Refused("bad_group")
        group["repos_hash"] = value["repos_hash"]
    return group


def read_entry(wire):
    """An entry as a verifier of version 3 reads it, before its chain: the
    wire object, R9.2's common fields, and its action's own fields by its
    rules (a group's, a host's machine and a scope's group ids by
    designs/groups.md §1, §2 and §7). Raises Refused with the code a
    verifier gives (`membership_invalid`'s detail)."""
    text, sig, kit_sig = entry_signed(wire)
    body = wire["body"]
    action = entry_str(body, "action")
    if action not in ACTION_FIELDS:
        raise Refused("malformed")
    entry_only(body, ENTRY_FIELDS + ACTION_FIELDS[action])
    account_id = entry_str(body, "account_id")
    if not 1 <= len(account_id.encode()) <= 128:
        raise Refused("malformed")
    genesis_hash = entry_hex(body["genesis_hash"]) if "genesis_hash" in body else None
    seq = entry_u64(body, "seq")
    if seq == 0:
        raise Refused("malformed")
    prev_hash = entry_hex(entry_field(body, "prev_hash"))
    signer = entry_str(body, "signer")
    if signer != "recovery" and re.fullmatch(ENTRY_ID, signer) is None:
        raise Refused("malformed")
    signed_at = entry_u64(body, "signed_at")
    entry = {
        "action": action,
        "account_id": account_id,
        "genesis_hash": genesis_hash,
        "seq": seq,
        "prev_hash": prev_hash,
        "signer": signer,
        "jcs": text,
        "sig": sig,
        "kit_sig": kit_sig,
        "hash": sha256(enc(["atem-membership-hash-v1", text])).hex(),
    }

    if action in ("genesis", "add", "recovery_add"):
        member = entry["member"] = entry_member(entry_field(body, "member"), signed_at)
        if action != "add" and not (member["native"] and member["roles"] == NATIVE_ROLES):
            raise Refused("bad_roles")
        if action == "genesis":
            if seq != 1 or prev_hash != "0" * 64 or genesis_hash is not None or signer != member["device_id"]:
                raise Refused("bad_genesis")
            entry["recovery_key"] = entry_key(entry_field(body, "recovery_key"), ("ed25519",))
    elif action == "remove":
        entry["device_id"] = entry_device_id(entry_field(body, "device_id"))
    elif action == "set_roles":
        roles = entry_strings(entry_field(body, "roles"))
        if roles == ["service"]:
            if "scope" not in body:
                raise Refused("bad_scope")
            scope = entry_scope(body["scope"])
            expires_at = entry_u64(body, "expires_at")
            entry_service_expiry(signed_at, expires_at)
            entry["change"] = {"native": False, "scope": scope, "expires_at": expires_at}
        else:
            if "scope" in body or "expires_at" in body:
                raise Refused("bad_roles")
            entry["change"] = {"native": True, "roles": entry_native_roles(roles)}
        entry["device_id"] = entry_device_id(entry_field(body, "device_id"))
    elif action == "add_host":
        host = entry_field(body, "host")
        if not isinstance(host, dict):
            raise Refused("malformed")
        entry_only(host, ("host_id", "host_trust_gen", "host_key", "machine"))
        host_id = entry_str(host, "host_id")
        if re.fullmatch(ENTRY_ID, host_id) is None or entry_u64(host, "host_trust_gen") == 0:
            raise Refused("malformed")
        entry["host"] = {
            "host_id": host_id,
            "gen": host["host_trust_gen"],
            "key": entry_key(entry_field(host, "host_key"), ("ed25519",)),
            "machine": entry_machine(host["machine"]) if "machine" in host else None,
        }
    elif action in ("remove_host", "host_enc_key"):
        entry["host_id"] = entry_str(body, "host_id")
        if re.fullmatch(ENTRY_ID, entry["host_id"]) is None:
            raise Refused("malformed")
        if action == "host_enc_key":
            entry["gen"] = entry_u64(body, "host_trust_gen")
            if entry["gen"] == 0:
                raise Refused("malformed")
            entry["enc_key"] = entry_key(entry_field(body, "enc_key"), ("x25519",))
            entry["enc_sig"] = entry_b64u(entry_str(body, "enc_sig"))
            # Absent means false, so `false` has one form: omitted (R9.1).
            if len(entry["enc_sig"]) != 64 or body.get("retire_previous", True) is not True:
                raise Refused("malformed")
            entry["retire_previous"] = "retire_previous" in body
    elif action == "set_recovery_key":
        entry["recovery_key"] = entry_key(entry_field(body, "recovery_key"), ("ed25519",))
        entry["kit"] = entry_str(body, "kit")
        if entry["kit"] not in ("current", "lost"):
            raise Refused("malformed")
    elif action in ("recovery_approve", "recovery_veto"):
        entry["target"] = entry_hex(entry_field(body, "target"))
    elif action == "k_backup":
        record = entry_field(body, "k_backup")
        if not isinstance(record, dict):
            raise Refused("malformed")
        entry_only(record, ("blob_version", "kids", "recovery_key", "backup_hash"))
        if entry_u64(record, "blob_version") == 0:
            raise Refused("malformed")
        if any(re.fullmatch(ENTRY_KID, kid) is None for kid in entry_strings(entry_field(record, "kids"))):
            raise Refused("malformed")
        entry["k_backup"] = {
            "blob_version": record["blob_version"],
            "recovery_key": entry_key(entry_field(record, "recovery_key"), ("ed25519",)),
        }
        entry_hex(entry_field(record, "backup_hash"))
    elif action == "group_set":
        entry["group"] = entry_group(entry_field(body, "group"))
    elif action == "group_remove":
        entry["group_id"] = entry_field(body, "group_id")
        if not isinstance(entry["group_id"], str) or re.fullmatch(ENTRY_UUID_V4, entry["group_id"]) is None:
            raise Refused("bad_group")

    # The recovery key signs a recovery_add and nothing else (R9.5).
    if (signer == "recovery") != (action == "recovery_add"):
        raise Refused("recovery_signer_action")
    if genesis_hash is None and action != "genesis":
        raise Refused("malformed")
    return entry


def read_unknown_entry(wire):
    """An entry of an action this verifier doesn't know (designs/groups.md
    §8), or None: R9.2's common fields in their forms, a well-formed action
    name that isn't a known one, no null, a jcs of at most 4096 bytes.
    Nothing else of it is read, so no array rule applies to it."""
    if not isinstance(wire, dict) or not isinstance(wire.get("body"), dict):
        return None
    body = wire["body"]
    try:
        sig = entry_b64u(wire.get("sig"))
        if body.get("type") != "atem-membership-entry" or not entry_nat(body.get("v")) or body["v"] != 1:
            return None
        action = entry_str(body, "action")
        if re.fullmatch(VERIFIER_ACTION, action) is None or action in ACTION_FIELDS:
            return None
        account_id = entry_str(body, "account_id")
        signer = entry_str(body, "signer")
        if not 1 <= len(account_id.encode()) <= 128 or (signer != "recovery" and re.fullmatch(ENTRY_ID, signer) is None):
            return None
        unknown = {
            "action": action,
            "account_id": account_id,
            "signer": signer,
            "sig": sig,
            "genesis_hash": entry_hex(entry_field(body, "genesis_hash")),
            "seq": entry_u64(body, "seq"),
            "prev_hash": entry_hex(entry_field(body, "prev_hash")),
        }
        entry_u64(body, "signed_at")
        unknown["jcs"] = jcs(body)
    except (Refused, NotStrict):  # a field out of its form; jcs refuses a null
        return None
    if unknown["seq"] == 0 or len(unknown["jcs"].encode()) > MAX_BODY_BYTES:
        return None
    return unknown


class DeviceList:
    """One verifier's device list (R9.2 to R9.5, designs/groups.md §1, §2,
    §8, §10, the delegated host-work design II.4.1), written here from
    those rules: what its entries derive (members and their standing, the
    recovery key and the pending records, hosts, their machine proofs and
    encryption keys, the live and the removed groups), the next entry's
    verdict (`check`: valid, deferred on a pending record, or invalid with
    the verifier's code), and what holds it (`hold_failures`)."""

    def __init__(self, genesis):
        member = genesis["member"]
        self.account_id, self.genesis_hash = genesis["account_id"], genesis["hash"]
        self.head = (1, genesis["hash"])
        self.hashes = {1: genesis["hash"]}  # seq -> entry hash
        self.add_hosts = {}  # (host_id, host_trust_gen) -> its add_host's seq
        self.members = {member["device_id"]: dict(member, status="active")}
        self.recovery_key = genesis["recovery_key"]
        self.retired_keys, self.used_keys = [], [genesis["recovery_key"]]
        self.pending_keys = {}  # a kit: "lost" replacement's entry hash -> its key
        self.records = {}  # pending-type entry hash -> {state, reason, signer, subject}
        self.hosts = {}  # host_id -> {host_id, gen, key, machine, removed, epoch}
        self.enc_keys, self.enc_keys_set = {}, {}  # host_id -> {current, previous?}; every key set since its add_host
        self.k_backup = None
        self.groups, self.removed_groups = {}, set()
        self.entries = [genesis]

    def copy(self):
        return copy.deepcopy(self)

    def manager(self, device_id):
        member = self.members.get(device_id)
        return member is not None and member["native"] and "manage" in member["roles"] and member["status"] == "active"

    def _enrolled(self, device_id):
        """The entries that made `device_id` a member: its genesis or add,
        or a recovery_add once it took effect."""
        return [
            entry
            for entry in self.entries
            if entry["action"] in ("genesis", "add", "recovery_add")
            and entry["member"]["device_id"] == device_id
            and (entry["action"] != "recovery_add" or self.records[entry["hash"]]["state"] == "active")
        ]

    def keys_ever(self, device_id):
        """Every auth_key the list ever held for a device id, each with the
        seq of the entry that enrolled it."""
        return [(entry["seq"], entry["member"]["key"]) for entry in self._enrolled(device_id)]

    def was_manager(self, device_id):
        """Whether a device id held manage at some point of the list: it
        entered as a native manager, or a set_roles gave it manage."""
        entered = any(entry["member"]["native"] and "manage" in entry["member"]["roles"] for entry in self._enrolled(device_id))
        return entered or any(
            entry["action"] == "set_roles" and entry["device_id"] == device_id and entry["change"]["native"] and "manage" in entry["change"]["roles"]
            for entry in self.entries
        )

    def current_host(self, host_id):
        host = self.hosts.get(host_id)
        return host if host is not None and not host["removed"] else None

    def _recovery_signature(self, sig, message):
        """A signature of the recovery key: the current key's, a pending
        replacement's (deferred on it), a replaced key's (retired) or none."""
        ok = lambda key: verify(key["alg"], b64u_decode(key["pub"]), sig, message)
        if ok(self.recovery_key):
            return None
        for record, key in self.pending_keys.items():
            if ok(key):
                return record
        raise Refused("recovery_key_retired" if any(ok(key) for key in self.retired_keys) else "bad_signature")

    def _target(self, device_id):
        """The target of a remove or set_roles: a current member, or a
        pending recovery_add's subject (the entry then waits for it)."""
        target = self.members.get(device_id)
        if target is None or target["status"] in ("cancelled", "removed"):
            raise Refused("not_a_member")
        return target, target["record"] if target["status"] == "pending" else None

    def _last_manager(self, device_id):
        return not any(self.manager(other) for other in self.members if other != device_id)

    def check(self, entry):
        """The next entry's verdict: ("valid",), ("deferred", record) or
        ("invalid", code), R9.2's checks in their order and then the
        action's."""
        try:
            deferred = self._check(entry)
        except Refused as refusal:
            return ("invalid", refusal.code)
        return ("deferred", deferred) if deferred else ("valid",)

    def _check(self, entry):
        if entry["account_id"] != self.account_id:
            raise Refused("wrong_account")
        if entry["genesis_hash"] != self.genesis_hash:
            raise Refused("genesis_mismatch")
        if entry["seq"] != self.head[0] + 1:
            raise Refused("wrong_seq")
        if entry["seq"] > MAX_ENTRIES:
            raise Refused("log_full")
        if entry["prev_hash"] != self.head[1]:
            raise Refused("wrong_prev_hash")
        action = entry["action"]
        deferred = None
        signing_input = enc(["atem-membership-entry-v1", entry["jcs"]])
        if entry["signer"] == "recovery":
            deferred = self._recovery_signature(entry["sig"], signing_input)
        else:
            signer = self.members.get(entry["signer"])
            if signer is None or not signer["native"] or "manage" not in signer["roles"]:
                raise Refused("signer_not_manager")
            if signer["status"] == "pending":
                deferred = signer["record"]
            elif signer["status"] != "active":
                raise Refused("signer_not_manager")
            if not verify(signer["key"]["alg"], b64u_decode(signer["key"]["pub"]), entry["sig"], signing_input):
                raise Refused("bad_signature")
        if action == "set_recovery_key" and entry["kit"] == "current":
            on = self._recovery_signature(entry["kit_sig"], enc(["atem-recovery-cosign-v1", entry["jcs"]]))
            deferred = deferred or on

        if action == "genesis":
            raise Refused("bad_genesis")
        if action in ("add", "recovery_add"):
            if entry["member"]["device_id"] in self.members:
                raise Refused("device_id_reused")
            if sum(m["status"] in ("active", "pending") for m in self.members.values()) >= MAX_MEMBERS:
                raise Refused("log_full")
        elif action == "remove":
            target, on = self._target(entry["device_id"])
            deferred = deferred or on
            if target["native"] and "manage" in target["roles"] and self._last_manager(entry["device_id"]):
                raise Refused("last_manager")
        elif action == "set_roles":
            target, on = self._target(entry["device_id"])
            deferred = deferred or on
            change = entry["change"]
            if target["native"] != change["native"]:
                raise Refused("bad_roles")
            still_manager = change["native"] and "manage" in change["roles"]
            if target["native"] and "manage" in target["roles"] and not still_manager and self._last_manager(entry["device_id"]):
                raise Refused("last_manager")
        elif action == "add_host":
            earlier = self.hosts.get(entry["host"]["host_id"])
            if earlier is not None and earlier["gen"] >= entry["host"]["gen"]:
                raise Refused("host_trust_gen_not_increasing")
            if (earlier is None or earlier["removed"]) and sum(not h["removed"] for h in self.hosts.values()) >= MAX_HOSTS:
                raise Refused("log_full")
        elif action == "remove_host":
            if self.current_host(entry["host_id"]) is None:
                raise Refused("not_a_host")
        elif action == "set_recovery_key":
            if entry["recovery_key"] in self.used_keys:
                raise Refused("recovery_key_reused")
        elif action in ("recovery_approve", "recovery_veto"):
            record = self.records.get(entry["target"])
            if record is None:
                raise Refused("not_a_recovery_entry")
            if action == "recovery_approve" and record["signer"] == entry["signer"]:
                raise Refused("self_approval")
        elif action == "k_backup":
            if self.k_backup is not None and entry["k_backup"]["blob_version"] <= self.k_backup["blob_version"]:
                raise Refused("blob_version_not_increasing")
            if entry["k_backup"]["recovery_key"] not in [self.recovery_key, *self.pending_keys.values()]:
                raise Refused("k_backup_kit_not_current")
        elif action == "group_set":
            # designs/groups.md §2, in its order.
            group = entry["group"]
            address = ascii_lower(group["address"])
            if group["id"] in self.removed_groups:
                raise Refused("group_removed")
            if any(self.current_host(host) is None for host in group["hosts"]):
                raise Refused("not_a_host")
            if any(pid != group["id"] and ascii_lower(live["address"]) == address for pid, live in self.groups.items()):
                raise Refused("address_taken")
            if group["id"] not in self.groups and len(self.groups) >= MAX_GROUPS:
                raise Refused("too_many_groups")
        elif action == "group_remove":
            if entry["group_id"] not in self.groups:
                raise Refused("not_a_group")
        elif action == "host_enc_key":
            # II.4.1: a current host, its newest add_host's generation, the
            # host's enc_sig with that add_host's key, a key never set since.
            host = self.current_host(entry["host_id"])
            if host is None:
                raise Refused("not_a_host")
            if entry["gen"] != host["gen"]:
                raise Refused("host_trust_gen_not_current")
            enc_pub = b64u_decode(entry["enc_key"]["pub"])
            binding = enc(["atem-host-enc-key-v1", self.account_id, unhex(self.genesis_hash), entry["host_id"], u64(entry["gen"]), enc_pub])
            if not verify("ed25519", b64u_decode(host["key"]["pub"]), entry["enc_sig"], binding):
                raise Refused("bad_enc_sig")
            if enc_pub in self.enc_keys_set.get(entry["host_id"], ()):
                raise Refused("enc_key_reused")
        return deferred

    def decide(self, on, state, reason):
        """A pending record's decision: its subject in effect or cancelled, or
        its key the recovery key (which cancels every pending recovery_add,
        signed by the key it replaces)."""
        record = self.records[on]
        record["state"], record["reason"] = state, reason
        if record["subject"] is not None:
            self.members[record["subject"]]["status"] = state
            return
        key = self.pending_keys.pop(on)
        if state == "active":
            self._replace_recovery_key(key)

    def _replace_recovery_key(self, key):
        self.retired_keys.append(self.recovery_key)
        self.recovery_key = key
        for on, record in self.records.items():
            if record["state"] == "pending" and record["subject"] is not None:
                self.decide(on, "cancelled", "kit_replaced")

    def wait_ended(self):
        """Every pending record's 24 h over, in the entries' order (R9.5)."""
        for on, record in self.records.items():
            if record["state"] == "pending":
                self.decide(on, "active", "wait_ended")

    def apply(self, entry):
        """Appends a checked entry: its own effect, a pending record, and
        the decision it makes of one still pending."""
        action, h = entry["action"], entry["hash"]
        if action == "add":
            self.members[entry["member"]["device_id"]] = dict(entry["member"], status="active")
        elif action == "recovery_add":
            subject = entry["member"]["device_id"]
            self.members[subject] = dict(entry["member"], status="pending", record=h)
            self.records[h] = {"state": "pending", "reason": None, "signer": entry["signer"], "subject": subject}
        elif action == "remove":
            self.members[entry["device_id"]]["status"] = "removed"
        elif action == "set_roles":
            self.members[entry["device_id"]].update({k: v for k, v in entry["change"].items() if k != "native"})
        elif action == "add_host":
            host = entry["host"]
            earlier = self.current_host(host["host_id"])
            # A current host paired again keeps its epoch and its groups.
            self.hosts[host["host_id"]] = dict(host, removed=False, epoch=earlier["epoch"] if earlier else entry["seq"])
            self.add_hosts[(host["host_id"], host["gen"])] = entry["seq"]
            self._void_enc_keys(host["host_id"])
        elif action == "remove_host":
            self.hosts[entry["host_id"]]["removed"] = True
            # Out of every live group at once (designs/groups.md §10).
            for group in self.groups.values():
                group["hosts"] = [host for host in group["hosts"] if host != entry["host_id"]]
            self._void_enc_keys(entry["host_id"])
        elif action == "set_recovery_key":
            self.used_keys.append(entry["recovery_key"])
            if entry["kit"] == "current":
                self._replace_recovery_key(entry["recovery_key"])
            else:
                self.pending_keys[h] = entry["recovery_key"]
                self.records[h] = {"state": "pending", "reason": None, "signer": entry["signer"], "subject": None}
        elif action in ("recovery_approve", "recovery_veto"):
            # A decision acts only while its target is pending here (R9.5).
            if self.records[entry["target"]]["state"] == "pending":
                state, reason = ("active", "approved") if action == "recovery_approve" else ("cancelled", "vetoed")
                self.decide(entry["target"], state, reason)
        elif action == "k_backup":
            self.k_backup = entry["k_backup"]
        elif action == "group_set":
            self.groups[entry["group"]["id"]] = dict(entry["group"])
        elif action == "group_remove":
            del self.groups[entry["group_id"]]
            self.removed_groups.add(entry["group_id"])
        elif action == "host_enc_key":
            public = b64u_decode(entry["enc_key"]["pub"])
            key = {"enc_kid": enc_kid(public), "pub": entry["enc_key"]["pub"], "seq": entry["seq"], "host_trust_gen": entry["gen"]}
            keys = {"current": key}
            if entry["host_id"] in self.enc_keys:  # one previous key only
                replaced = self.enc_keys[entry["host_id"]]["current"]
                keys["previous"] = dict(replaced, retired=entry["retire_previous"], replaced_at_seq=entry["seq"])
            self.enc_keys[entry["host_id"]] = keys
            self.enc_keys_set.setdefault(entry["host_id"], set()).add(public)
        self.head = (entry["seq"], h)
        self.hashes[entry["seq"]] = h
        self.entries.append(entry)

    def _void_enc_keys(self, host_id):
        """A newer add_host of the host, or its remove_host: no key until an
        entry for the new generation (II.4.1)."""
        self.enc_keys.pop(host_id, None)
        self.enc_keys_set.pop(host_id, None)

    def hold_failures(self, unknown):
        """Why an entry of an unknown action doesn't hold this list
        (designs/groups.md §8); empty when it does: this list's account
        and genesis, the next seq chained to the head, signed by a native
        manager in effect here, the signature verifying."""
        failures = [
            what
            for what, ok in (
                ("account", unknown["account_id"] == self.account_id),
                ("genesis", unknown["genesis_hash"] == self.genesis_hash),
                ("seq", unknown["seq"] == self.head[0] + 1),
                ("prev_hash", unknown["prev_hash"] == self.head[1]),
                ("signer", self.manager(unknown["signer"])),
            )
            if not ok
        ]
        if "signer" not in failures:
            key = self.members[unknown["signer"]]["key"]
            message = enc(["atem-membership-entry-v1", unknown["jcs"]])
            if not verify(key["alg"], b64u_decode(key["pub"]), unknown["sig"], message):
                failures.append("signature")
        return failures

    def messaging_groups(self, a, b):
        """The live groups with messaging that hold both hosts, by id
        (designs/groups.md §6); none for a host and itself."""
        if a == b:
            return []
        return sorted(
            (pid for pid, p in self.groups.items() if p["messaging"] and a in p["hosts"] and b in p["hosts"]),
            key=str.encode,
        )

    def group_refusal(self, pid, sender, receiver):
        """Why an envelope under the group `pid` is refused, or None
        (designs/messages-and-tasks.md §4.1): no such live group or its
        messaging off, else one that doesn't hold both hosts."""
        group = self.groups.get(pid)
        if group is None or not group["messaging"]:
            return "messaging_off"
        return None if {sender, receiver} <= set(group["hosts"]) else "sender_left_the_group"

    def state(self):
        """What the vectors' `expect` states of a list: the current hosts
        and their generation, their machine proofs (only when one has one),
        the live groups by id, each as it stands, the removed ids, the
        pairs of hosts that may message each other with the groups that
        grant it, and the hosts' encryption keys."""
        current = sorted((host_id for host_id, host in self.hosts.items() if not host["removed"]), key=str.encode)
        state = {
            "hosts": {host_id: self.hosts[host_id]["gen"] for host_id in current},
            "groups": {pid: {k: v for k, v in p.items() if k != "id"} for pid, p in self.groups.items()},
            "removed_groups": sorted(self.removed_groups, key=str.encode),
            "messaging": [
                {"hosts": [a, b], "groups": self.messaging_groups(a, b)}
                for i, a in enumerate(current)
                for b in current[i + 1 :]
                if self.messaging_groups(a, b)
            ],
            "host_enc_keys": copy.deepcopy(self.enc_keys),
        }
        machines = {host_id: self.hosts[host_id]["machine"] for host_id in current if self.hosts[host_id]["machine"]}
        if machines:
            state["machines"] = machines
        return state


def entry_verdict(devices, wire):
    """What a verifier whose list is `devices` (None: it has none, and takes
    a genesis) makes of a wire entry: ("valid",), ("deferred", record),
    ("invalid", code), or ("hold", {seq, action}) for an entry it can't read
    that holds its list. With the entry as read (None when it doesn't read)
    and, for an entry of an unknown action that doesn't hold, why not."""
    try:
        entry = read_entry(wire)
    except Refused as refusal:
        unknown = read_unknown_entry(wire) if devices is not None else None
        failures = devices.hold_failures(unknown) if unknown is not None else None
        if failures == []:
            return ("hold", {"seq": unknown["seq"], "action": unknown["action"]}), None, None
        return ("invalid", refusal.code), None, failures
    if devices is not None:
        return devices.check(entry), entry, None
    if entry["action"] != "genesis":
        return ("invalid", "bad_genesis"), entry, None
    key = entry["member"]["key"]
    self_signed = verify(key["alg"], b64u_decode(key["pub"]), entry["sig"], enc(["atem-membership-entry-v1", entry["jcs"]]))
    return (("valid",) if self_signed else ("invalid", "bad_signature")), entry, None


def device_list(wires):
    """The verifier's list after a chain from its genesis, each entry valid
    on those before it."""
    devices = None
    for index, wire in enumerate(wires):
        verdict, entry, _ = entry_verdict(devices, wire)
        if verdict != ("valid",):
            raise ValueError(f"entry {index + 1} of the chain isn't valid on those before it: {verdict}")
        if devices is None:
            devices = DeviceList(entry)
        else:
            devices.apply(entry)
    return devices


def host_key_name(host_id, host_trust_gen):
    return host_id if host_trust_gen == 1 else f"{host_id}-gen-{host_trust_gen}"


class Replay:
    """The hosts' keys a chain names, by host id and generation. Authority
    (removals, waits) is the verifier's."""

    def __init__(self, bodies):
        self.hosts = {}
        for body in bodies:
            if body["action"] == "add_host":
                host = body["host"]
                self.hosts[(host["host_id"], host["host_trust_gen"])] = host["host_key"]


def check_membership_log(file, data, report, context):
    """The device list's vectors: every entry's jcs, signing input and
    entry_hash, and its verdict derived with the verifier written above. A
    chained vector is judged on log L and its `chain`: held with its
    unknown_action, refused with its reason, or valid with the state the
    list derives after it (`expect`). Any other is judged on its own
    ancestry (through prev_hash), as it stands and with every wait before it
    over: accepted (valid, or deferred on a pending record), or refused.
    And `addresses`: the address an app gives each named group."""
    keys = context["keys"]
    context["membership_log"] = data
    vectors = data["log"] + data["others"]
    by_label = {}
    by_hash = {}
    for vector in vectors:
        label = vector["label"]
        if label in by_label:
            with report.case(file, label) as case:
                case.fail("label used twice")
        by_label[label] = vector
        by_hash.setdefault(vector["entry_hash"], vector)
    genesis_hash = data["genesis_hash"]
    context["genesis_hash"] = unhex(genesis_hash)
    log_labels = [v["label"] for v in data["log"]]

    def ancestry(body):
        """The labels of the entries before `body`, genesis first (through
        prev_hash)."""
        labels = []
        while body["seq"] > 1:
            prev = by_hash.get(body["prev_hash"])
            if prev is None or prev["entry"]["body"]["seq"] != body["seq"] - 1:
                raise ValueError(f"prev_hash {body['prev_hash'][:12]}… names no entry at seq {body['seq'] - 1}")
            body = prev["entry"]["body"]
            labels.append(prev["label"])
        return labels[::-1]

    lists = {}

    def devices_after(labels):
        """The verifier's list after the entries `labels`, each valid on
        those before it."""
        labels = tuple(labels)
        if labels not in lists:
            before = devices_after(labels[:-1]) if len(labels) > 1 else None
            verdict, entry, _ = entry_verdict(before, by_label[labels[-1]]["entry"])
            if verdict != ("valid",):
                raise ValueError(f"{labels[-1]} isn't valid after {', '.join(labels[:-1]) or 'nothing'}: {verdict}")
            lists[labels] = DeviceList(entry) if before is None else before.copy()
            if before is not None:
                lists[labels].apply(entry)
        return lists[labels]

    derived = context["membership_verdicts"] = {}
    for vector in vectors:
        label = vector["label"]
        with report.case(file, label) as case:
            wire = vector["entry"]
            body = wire["body"]
            text = jcs(body)
            if "jcs" in vector:
                case.equal(text, vector["jcs"], "jcs")
            else:
                case.check(True, "jcs computed")
            signing_input = enc(["atem-membership-entry-v1", text])
            if "signing_input_hex" in vector:
                case.equal(signing_input.hex(), vector["signing_input_hex"], "signing input")
            case.equal(sha256(enc(["atem-membership-hash-v1", text])).hex(), vector["entry_hash"], "entry_hash")

            # Where it is judged, and the verdict derived there.
            chained = "chain" in vector
            before = log_labels + vector["chain"] if chained else ancestry(body)
            where = f"L + [{', '.join(vector['chain'])}]" if chained else "its ancestry"
            devices = devices_after(before) if before else None
            verdict, entry, unheld = entry_verdict(devices, wire)
            derived[label] = verdict
            refused = verdict[1] if verdict[0] == "invalid" else None
            if chained and "hold" in vector:
                case.equal(verdict, ("hold", vector["hold"]), f"held on {where}: unknown_action")
                case.check("valid" not in vector and "expect" not in vector, "neither valid nor expect")
            elif chained and vector.get("valid") is False:
                case.equal(verdict, ("invalid", vector["reason"]), f"refused on {where}")
                case.check(vector["note"].endswith(vector["reason"]), "its note names the reason")
                case.check("expect" not in vector, "no expect")
                if unheld:
                    case.check(True, f"no hold ({', '.join(unheld)})")
            elif chained:
                case.equal(verdict, ("valid",), f"valid on {where}")
                if verdict == ("valid",) and "expect" in vector:
                    after = devices.copy()
                    after.apply(entry)
                    case.equal(after.state(), vector["expect"], "the state the list derives after it")
                    case.check("valid" not in vector, "expect in place of valid")
                else:
                    case.equal(vector.get("valid"), True, "valid: true")
            else:
                later = verdict
                if devices is not None and any(record["state"] == "pending" for record in devices.records.values()):
                    waited = devices.copy()
                    waited.wait_ended()
                    later = entry_verdict(waited, wire)[0]
                if vector.get("valid") is False:
                    while_waiting = f"; {verdict[0]} while its waits run" if later != verdict else ""
                    case.check(later[0] == "invalid", f"refused on {where} ({later[-1]}{while_waiting})", f"got {later}")
                    if "reason" in vector:
                        case.equal(later[-1], vector["reason"], "its reason")
                else:
                    case.check("reason" not in vector, "no reason")
                    case.check(verdict[0] in ("valid", "deferred"), f"{verdict[0]} on {where}", f"got {verdict}")
                    if later != verdict:
                        case.check(later[0] in ("valid", "deferred"), f"{later[0]} with its waits over", f"got {later}")

            # The keys it carries are test keys.
            carried = []
            if "member" in body:
                carried.append((body["member"]["auth_key"], body["member"]["device_id"] + "/auth"))
                if "enc_key" in body["member"]:
                    carried.append((body["member"]["enc_key"], body["member"]["device_id"] + "/enc"))
            if "host" in body:
                host = body["host"]
                expected = f"{host_key_name(host['host_id'], host['host_trust_gen'])}/host_key"
                carried.append((host["host_key"], expected))
            if body["action"] == "host_enc_key":
                carried.append((body["enc_key"], None))
            for key in ("recovery_key",):
                if key in body:
                    carried.append((body[key], None))
            for key, expected in carried:
                name = keys.name_of(b64u_decode(key["pub"]))
                case.check(name is not None, f"{key['alg']} key is a test key ({name})")
                # A device or host with keys of its own in r9-vectors-keys
                # carries them in log L's chain (others reuse, e.g., dev-evil's).
                own = expected is not None and expected.split("/")[0] in keys.keys
                if own and body.get("genesis_hash", vector["entry_hash"]) == genesis_hash:
                    case.equal(name, expected, "the key of its device or host")

            # A refused entry is refused for its reason alone: its signature
            # still verifies with the key its list holds for its signer,
            # unless the signature is what the verdict refuses.
            signer = body.get("signer")
            if refused is not None and devices is not None:
                key = devices.recovery_key if signer == "recovery" else (devices.members.get(signer) or {}).get("key")
                if key is not None:
                    ok = verify(key["alg"], b64u_decode(key["pub"]), b64u_decode(wire["sig"]), signing_input)
                    for_its_signature = refused in ("bad_signature", "recovery_key_retired") or unheld == ["signature"]
                    case.check(
                        ok != for_its_signature,
                        f"{key['alg']} signature by {signer}" if ok else f"the signature isn't {signer}'s",
                        "it verifies" if ok else "it doesn't verify",
                    )
            if label == "E7_retry":
                case.check(wire["sig"] != by_label["E7"]["entry"]["sig"], "another signature than E7's")
                case.equal(vector["entry_hash"], by_label["E7"]["entry_hash"], "the same entry as E7")

            # The recovery key's co-signature (R9.5): its input.
            if "kit_sig" in wire:
                cosign_input = enc(["atem-recovery-cosign-v1", text])
                case.equal(cosign_input.hex(), vector.get("kit_signing_input_hex"), "kit signing input")

            # The input of a host's enc_sig over its encryption key (II.4.1),
            # wherever the binding's own fields parse (`enc_sig_input_hex`
            # given).
            if body["action"] == "host_enc_key" and "enc_sig_input_hex" not in vector:
                gen = body["host_trust_gen"]
                broken = (
                    not isinstance(gen, int)
                    or gen < 1
                    or body["enc_key"].get("alg") != "x25519"
                    or len(b64u_decode(body["enc_key"]["pub"])) != 32
                    or len(b64u_decode(body["enc_sig"])) != 64
                )
                case.check(broken, "no enc_sig input: its binding's fields don't parse")
                case.check(refused in ("malformed", "wrong_alg"), "refused for the binding's shape")
            elif body["action"] == "host_enc_key":
                enc_input = enc(
                    [
                        "atem-host-enc-key-v1",
                        body["account_id"],
                        unhex(body["genesis_hash"]),
                        body["host_id"],
                        u64(body["host_trust_gen"]),
                        b64u_decode(body["enc_key"]["pub"]),
                    ]
                )
                case.equal(enc_input.hex(), vector.get("enc_sig_input_hex"), "enc_sig input")

    with report.case(file, "log L") as case:
        case.equal(by_label["E1"]["entry_hash"], genesis_hash, "genesis_hash = E1's entry_hash")
        case.equal(data["head"], {"seq": 6, "hash": by_label["E6"]["entry_hash"]}, "head = (6, E6)")
        case.equal(log_labels, ["E1", "E2", "E3", "E4", "E5", "E6"], "E1..E6 in order")

    with report.case(file, "coverage") as case:
        codes = {verdict[1] for verdict in derived.values() if verdict[0] == "invalid"}
        for code in ("bad_group", "group_removed", "not_a_host", "address_taken", "too_many_groups", "not_a_group"):
            case.check(code in codes, f"{code} derived")
        held = [label for label, verdict in derived.items() if verdict[0] == "hold"]
        case.check(bool(held), f"an unknown action holds the list ({', '.join(held)})")
        unread = [v["label"] for v in vectors if v["entry"]["body"]["action"] not in ACTION_FIELDS]
        case.check(any(derived.get(label) == ("invalid", "malformed") for label in unread), "one that doesn't hold is malformed")
        accepted = [v["entry"]["body"] for v in vectors if derived.get(v["label"]) == ("valid",)]
        machines = {body["host"]["machine"]["kind"] for body in accepted if "machine" in body.get("host", {})}
        case.equal(sorted(machines), ["fingerprint", "secure_enclave", "tpm2"], "each kind of machine proof accepted")
        case.check(any("groups" in body.get("scope", {}) for body in accepted), "a service scope with group ids accepted")

    for index, c in enumerate(data["addresses"]):
        with report.case(file, f"address {index}") as case:
            address = group_address(c["name"], c["taken"])
            case.equal(address, c["address"], f"{c['name'][:40]!r} beside {len(c['taken'])} taken: {address}")
            case.check(group_address_ok(address), "an address by the rule")
            case.check(ascii_lower(address) not in {ascii_lower(t) for t in c["taken"]}, "not a taken one")


# ------------------------------------------ r9-vectors-required-verifier

# The scope ops a service's entry waits for the device check with, and the
# first verifier version that accepts an entry the check covers
# (designs/groups.md §9).
CHECKED_OPS = {"launch", "message", "notify"}
CHECKED_SINCE = 3


def required_version(body_json):
    """The device check's requirement for one unsigned entry body
    (designs/groups.md §9), or Refused with the code a verifier gives a
    body of that shape: the text strict I-JSON within 16 KiB (malformed),
    then the body read as a received entry's (read_entry) beside a
    placeholder signature, and a placeholder kit_sig on a set_recovery_key
    with kit current. {action, minimum_version} for a group_set, a
    group_remove, and a service's add or set_roles whose scope holds
    launch, message or notify; None for every other entry."""
    body = vr_strict(body_json, VR_MAX_OBJECT_BYTES)
    wire = {"body": body, "sig": b64u_encode(bytes(64))}
    if isinstance(body, dict) and body.get("action") == "set_recovery_key" and body.get("kit") == "current":
        wire["kit_sig"] = wire["sig"]
    entry = read_entry(wire)
    action = entry["action"]
    if action == "add":
        scope = None if entry["member"]["native"] else entry["member"]["scope"]
    elif action == "set_roles":
        scope = None if entry["change"]["native"] else entry["change"]["scope"]
    else:
        scope = None
    checked = action in ("group_set", "group_remove") or (scope is not None and bool(CHECKED_OPS & set(scope["ops"])))
    return {"action": action, "minimum_version": CHECKED_SINCE} if checked else None


def check_required_verifier(file, data, report, context):
    """Every case's answer derived here from designs/groups.md §9 and the
    entry reader (required_version): the requirement, null for an entry that
    doesn't wait for the device check, or the refusal's code. A label
    starting with a capital letter is that entry of
    r9-vectors-membership-log: its body's jcs, and a refusal there is the
    verdict that file's checker derived for the signed entry."""
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"] for v in mlog["log"] + mlog["others"]}
    verdicts = context["membership_verdicts"]
    seen, required, refused, ops = set(), set(), set(), set()
    for c in data["cases"]:
        label = c["label"]
        with report.case(file, f"case {label}") as case:
            case.check(label not in seen, "a label of its own")
            seen.add(label)
            try:
                got = {"requirement": required_version(c["body_json"])}
            except Refused as e:
                got = {"reject": True, "reason": e.code}
                refused.add(e.code)
            case.equal(got, {k: v for k, v in c.items() if k not in ("label", "body_json", "note")}, f"derived: {got}")
            if got.get("requirement") is not None:
                required.add(got["requirement"]["action"])
                body = json.loads(c["body_json"])
                if body["action"] in ("add", "set_roles"):
                    scope = body["member"]["scope"] if body["action"] == "add" else body["scope"]
                    ops |= CHECKED_OPS & set(scope["ops"])
            if label[0].isupper():
                case.check(label in entries, "an entry of r9-vectors-membership-log")
                if label in entries:
                    case.equal(c["body_json"], jcs(entries[label]["body"]), "its body's jcs")
                    if "reason" in got:
                        case.equal(verdicts.get(label), ("invalid", got["reason"]), "the signed entry's verdict there")
    with report.case(file, "coverage") as case:
        case.equal(sorted(required), ["add", "group_remove", "group_set", "set_roles"], "each action the check covers required")
        case.check(
            {"malformed", "too_large", "unknown_field", "array_not_canonical", "wrong_alg", "bad_scope", "bad_group"} <= refused,
            "the shapes a verifier refuses",
            f"got {sorted(refused)}",
        )
        case.equal(ops, CHECKED_OPS, "each op that waits for the check in a required scope")


# ------------------------------------------- r9-vectors-host-work-control

LOG_L = ["E1", "E2", "E3", "E4", "E5", "E6"]
# The most counted record ids a principal's part keeps (ControlState, decision 19).
MAX_RECORD_IDS = 256
# The control vectors' records by label, for the sequence checks.
CONTROL_BY_LABEL = {}
CONTROL_TYPE = "atem-host-work-control"
CONTROL_LABEL = "atem-host-work-control-v1"
# A control record's body fields (delegated host-work I.5.3).
CONTROL_FIELDS = {
    "type", "v", "account_id", "genesis_hash", "origin", "feed_id", "principal", "principal_key", "signer",
    "action", "interrupt_running", "record_id", "issued_at", "about",
}
CONTROL_ACTIONS = ("cover", "revoke", "hold", "release", "interrupt_running")
# The body types R9.1's signed objects have.
SIGNED_TYPES = {
    "atem-membership-entry", "atem-browser-grant", "atem-push-hint", "atem-seen", "atem-host-route",
    "atem-host-work-control", "atem-envelope", "atem-result", "atem-native-envelope", "atem-verifier-report",
    "atem-signer-report", "atem-station-binding", "atem-custody",
}


def by_label_of(label):
    return CONTROL_BY_LABEL[label]


def control_no_null_or_array(value):
    """R9.1 over a control record's body, which has no array: null_value or
    array_not_canonical for the first one met, keys in byte order."""
    if value is None:
        raise Refused("null_value")
    if isinstance(value, list):
        raise Refused("array_not_canonical")
    if isinstance(value, dict):
        for key in sorted(value, key=str.encode):
            control_no_null_or_array(value[key])


def control_object(body):
    """R9.1's object rules over a control record's body, or Refused with
    the reader's code: an object whose `type` is a string (malformed), one
    R9.1 knows (unknown_type) and this one (wrong_type: another type's own
    rules aren't read here), `v` 1 (malformed), no null (null_value) and no
    array (array_not_canonical), its jcs canonical (not_canonical) and at
    most 4096 bytes (too_large)."""
    if not isinstance(body, dict) or not isinstance(body.get("type"), str):
        raise Refused("malformed")
    if body["type"] != CONTROL_TYPE:
        raise Refused("wrong_type" if body["type"] in SIGNED_TYPES else "unknown_type")
    if type(body.get("v")) is not int or body["v"] != 1:
        raise Refused("malformed")
    control_no_null_or_array(body)
    try:
        text = jcs(body)
    except NotStrict:
        raise Refused("not_canonical")
    if len(text.encode()) > MAX_BODY_BYTES:
        raise Refused("too_large")


def control_fields(body):
    """A control record's fields (delegated host-work I.5.3) over a body
    that passed control_object, or Refused with the first failure in the
    reader's order: a field outside the fourteen (unknown_field); `about`
    an object (malformed) of `integration_id` and `by` only (unknown_field);
    then, each `malformed`: `account_id` 1 to 128 bytes, `genesis_hash` 64
    lowercase hex, `principal` `service:<device id>`, `signer` the
    principal or `member:<device id>`, `action` one of the five, `origin`
    in its exact form, `feed_id` a UUID v4, `principal_key` 64 lowercase
    hex, `interrupt_running` a boolean on a revoke (on any other action it
    is field_not_allowed), `record_id` a UUID v4, `issued_at` an integer
    within 2^53 - 1, `about.by` 1 to 32 of [a-z_], `about.integration_id`
    an id. Returns the body."""
    if not set(body) <= CONTROL_FIELDS:
        raise Refused("unknown_field")
    about = body.get("about")
    if not isinstance(about, dict):
        raise Refused("malformed")
    if not set(about) <= {"integration_id", "by"}:
        raise Refused("unknown_field")

    def text_of(value, pattern):
        return isinstance(value, str) and re.fullmatch(pattern, value) is not None

    def need(ok):
        if not ok:
            raise Refused("malformed")

    account = body.get("account_id")
    need(isinstance(account, str) and 1 <= len(account.encode()) <= 128)
    need(text_of(body.get("genesis_hash"), HEX64))
    need(sr_device_id(body.get("principal"), "service:"))
    need(body.get("signer") == body["principal"] or sr_device_id(body.get("signer"), "member:"))
    need(body.get("action") in CONTROL_ACTIONS)
    need(relay_origin_ok(body.get("origin")))
    need(text_of(body.get("feed_id"), UUID_V4))
    need(text_of(body.get("principal_key"), HEX64))
    if body["action"] == "revoke":
        need(isinstance(body.get("interrupt_running"), bool))
    elif "interrupt_running" in body:
        raise Refused("field_not_allowed")
    need(text_of(body.get("record_id"), UUID_V4))
    need(vr_int(body.get("issued_at")))
    need(text_of(about.get("by"), r"[a-z_]{1,32}"))
    need(text_of(about.get("integration_id"), OPAQUE_ID))
    return body


def read_control_body(body):
    """A control record's body as its reader takes it: R9.1's object rules
    (control_object), then its fields (control_fields)."""
    control_object(body)
    return control_fields(body)


def read_control_record(wire):
    """A wire control record as its reader takes it, or Refused with the
    reader's code: {body, sig} with the sig base64url (malformed), the
    body's object rules, nothing beside the two (kit_sig_unexpected for a
    kit_sig, malformed for anything else), then the body's fields. Returns
    (body, sig)."""
    if not isinstance(wire, dict) or "body" not in wire or not isinstance(wire.get("sig"), str):
        raise Refused("malformed")
    try:
        sig = b64u_decode(wire["sig"])
    except ValueError:
        raise Refused("malformed")
    control_object(wire["body"])
    if "kit_sig" in wire:
        try:
            b64u_decode(wire["kit_sig"])
        except ValueError:
            raise Refused("malformed")
        raise Refused("kit_sig_unexpected")
    if set(wire) != {"body", "sig"}:
        raise Refused("malformed")
    return control_fields(wire["body"]), sig


def control_verdict(body, sig, devices):
    """verify_control (delegated host-work I.5.4) of a record as read, on
    the list `devices`: {verdict: valid, signer} (with key_seq, the seq of
    the entry that enrolled the key, for the principal's own key), or
    {verdict: pending | refused, reason}. In its order: the account
    (wrong_account). The principal's own key signs every action: the
    principal a member (principal_unknown, pending) that is a service
    (not_a_service), the key it ever had whose SHA-256 is `principal_key`
    (key_mismatch), the signature (bad_signature). A `member:` signer signs
    only a revoke or an interrupt_running (signer_not_allowed) and must be
    a native manager in effect at the head; one that no later entry can
    make one (removed, cancelled, or a service) is refused before the
    principal is looked at, one the list doesn't hold yet (none, or a
    recovery_add still waiting: signer_unknown, pending) and an active
    native without manage after it; then the signature. A signer that
    isn't a manager is removed_manager when it held manage at some point
    and a key it ever had verifies the record, bad_signature when none
    does, signer_not_allowed when it never held manage."""
    message = enc([CONTROL_LABEL, jcs(body)])

    def refused(reason):
        return {"verdict": "refused", "reason": reason}

    def pending(reason):
        return {"verdict": "pending", "reason": reason}

    def signed_by(key):
        return verify(key["alg"], b64u_decode(key["pub"]), sig, message)

    def service_key():
        """(seq, key) of the principal's key the body names, or a verdict."""
        name = body["principal"][len("service:"):]
        member = devices.members.get(name)
        if member is None:
            return pending("principal_unknown")
        if member["native"]:
            return refused("not_a_service")
        named = [(seq, key) for seq, key in devices.keys_ever(name) if sha256(b64u_decode(key["pub"])).hex() == body["principal_key"]]
        return named[0] if named else refused("key_mismatch")

    if (body["account_id"], body["genesis_hash"]) != (devices.account_id, devices.genesis_hash):
        return refused("wrong_account")
    if body["signer"] == body["principal"]:
        found = service_key()
        if isinstance(found, dict):
            return found
        if not signed_by(found[1]):
            return refused("bad_signature")
        return {"verdict": "valid", "signer": body["signer"], "key_seq": found[0]}

    if body["action"] not in ("revoke", "interrupt_running"):
        return refused("signer_not_allowed")
    name = body["signer"][len("member:"):]
    member = devices.members.get(name)

    def not_a_manager():
        if not devices.was_manager(name):
            return refused("signer_not_allowed")
        return refused("removed_manager" if any(signed_by(key) for _, key in devices.keys_ever(name)) else "bad_signature")

    if devices.manager(name):
        standing = "manager"
    elif member is None or member["status"] == "pending":
        standing = "unknown"
    elif member["native"] and member["status"] == "active":
        standing = "not a manager"
    else:
        return not_a_manager()
    found = service_key()
    if isinstance(found, dict):
        return found
    if standing == "unknown":
        return pending("signer_unknown")
    if standing == "not a manager":
        return not_a_manager()
    if not signed_by(member["key"]):
        return refused("bad_signature")
    return {"verdict": "valid", "signer": body["signer"]}


def test_key_of(keys, name):
    """The `auth` key, or the `host_key`, of a test key name: (alg, public)."""
    entry = keys.keys[name]
    part = "auth" if "auth" in entry else "host_key"
    return entry[part].get("alg", "ed25519"), unhex(entry[part]["pub_hex"])


def check_host_work_control(file, data, report, context):
    """Control records (delegated host-work I.5.3 to I.5.5): every body's
    jcs, its signing input and signature (by the test key named, the key
    each chain names for the body's signer wherever the chain holds it),
    each record's parse (read_control_record: read, or refused with its
    code) and its verdict on each of its chains (control_verdict: valid
    with its signer, pending or refused with its reason), each service
    record's principal_key against the r9_svc of the principal's auth_key
    on the record's own chains; then the sequences: each step's position
    against the stations, its record's verification on the step's list
    (derive_verification), the record digests a sequence's state keeps (by
    principal, then record_id: the SHA-256 of a body of that principal with
    that id), each `why` (of its kind, and on each effect exactly when it
    isn't in force), and, from the steps alone, the bound (derive_bound)
    and O1's signed-time rule (derive_hold_time); and the snapshot cases
    (derive_snapshot). The other per-effect results of a sequence's steps
    are the Rust runner's and the binding suites' (R9.12)."""
    keys = context["keys"]
    mlog = context["membership_log"]
    # The chains name membership-log labels, or this file's own entries.
    wires = {v["label"]: v["entry"] for v in mlog["log"] + mlog["others"] + data["entries"]}
    lists = {}

    def devices(chain):
        """The verifier's list after log L and a chain."""
        chain = tuple(chain)
        if chain not in lists:
            lists[chain] = device_list([wires[label] for label in LOG_L + list(chain)])
        return lists[chain]

    with report.case(file, "entries") as case:
        check_report_entries(case, data, mlog)
        case.check(all(e["label"] not in {v["label"] for v in mlog["log"] + mlog["others"]} for e in data["entries"]), "the file's own labels")
    with report.case(file, "account") as case:
        case.equal(data["account_id"], mlog["account_id"], "log L's account_id")
        case.equal(data["genesis_hash"], mlog["genesis_hash"], "log L's genesis_hash")
    with report.case(file, "services") as case:
        for name, service in data["services"].items():
            public = b64u_decode(service["auth_key"]["pub"])
            case.equal(sha256(public).hex(), service["r9_svc"], f"{name} r9_svc = SHA-256 of its auth_key")
            case.equal(devices([]).keys_ever(name), [(service["seq"], service["auth_key"])], f"{name}'s auth_key in log L, enrolled at seq {service['seq']}")

    context["host_work_control"] = data
    by_label = {}
    jcs_by_record_id = {}
    verdicts = {}  # (label, chain) -> the verdict derived
    parse_codes, verdict_kinds = set(), set()
    stations = {(station["origin"], station["feed_id"]) for station in data["stations"].values()}

    def verdict_on(label, chain):
        """A record's verdict on L + chain, derived (control_verdict); a
        record its parse refuses has none."""
        key = (label, tuple(chain))
        if key not in verdicts:
            body, sig = read_control_record(by_label[label]["record"])
            verdicts[key] = control_verdict(body, sig, devices(chain))
        return verdicts[key]

    for vector in data["records"]:
        label = vector["label"]
        by_label[label] = vector
        with report.case(file, label) as case:
            wire = vector["record"]
            case.equal(sorted(wire), ["body", "sig"], "wire {body, sig}")
            body = wire["body"]
            case.equal((body.get("type"), body.get("v")), (CONTROL_TYPE, 1), "type and v")
            text = jcs(body)
            case.equal(text, vector["jcs"], "jcs")
            case.check(len(text.encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            jcs_by_record_id.setdefault((body["principal"], body["record_id"]), set()).add(text)
            signing_input = enc([CONTROL_LABEL, text])
            case.equal(signing_input.hex(), vector["signing_input_hex"], "signing input")

            # The parse: read, or refused with its code.
            try:
                read_control_record(wire)
                parse_error = None
            except Refused as refusal:
                parse_error = refusal.code
                parse_codes.add(parse_error)
            case.equal(parse_error, vector.get("parse_error"), "the record's parse" + (f": refused {parse_error}" if parse_error else ": read"))
            case.check((parse_error is None) == ("checks" in vector), "checks exactly for a record its parse reads")

            # Its verdict on each of its chains.
            checks = vector.get("checks", [])
            derived = [dict(verdict_on(label, c["chain"]), chain=c["chain"]) for c in checks]
            if checks:
                case.equal(derived, checks, "verify_control on each chain: " + ", ".join(v.get("reason", v["verdict"]) for v in derived))
            reasons = {v.get("reason") for v in derived}
            verdict_kinds.update(v.get("reason") or ("valid by " + v["signer"].partition(":")[0]) for v in derived)
            chains = [c["chain"] for c in checks] or [[]]

            # The signature, by the test key named.
            alg, public = test_key_of(keys, vector["signed_with"])
            ok = verify(alg, public, b64u_decode(wire["sig"]), signing_input)
            if "bad_signature" in reasons:
                case.check(not ok, f"{alg} signature refused (bad_signature)")
            else:
                case.check(ok, f"{alg} signature by {vector['signed_with']}")
            # That key is the one each chain names for the signer, where it holds one.
            for chain in chains:
                named = devices(chain).members.get(body["signer"].partition(":")[2])
                if named is None:
                    case.check(True, f"{body['signer']} not in L + {chain}")
                else:
                    case.equal(
                        (named["key"]["alg"], b64u_decode(named["key"]["pub"])),
                        (alg, public),
                        f"{body['signer']}'s key in L + {chain}",
                    )

            # A service record's principal_key beside its key's r9_svc, the
            # key looked up on the record's own chains (the first that holds
            # the principal: L for svc-discord, SO7 for svc-other; L for a
            # record the parse refuses, which has none).
            if "r9_svc" in vector:
                kind, _, name = body["principal"].partition(":")
                held = [m["key"] for m in (devices(chain).members.get(name) for chain in chains) if m is not None and not m["native"]]
                case.check(kind == "service" and bool(held), "a service one of its chains holds")
                r9_svc = sha256(b64u_decode(held[0]["pub"])).hex()
                case.equal(r9_svc, vector["r9_svc"], "r9_svc = SHA-256 of the principal's auth_key")
                if "key_mismatch" in reasons:
                    case.check(body["principal_key"] != r9_svc, "principal_key names another key (key_mismatch)")
                else:
                    case.equal(body["principal_key"], r9_svc, "principal_key = r9_svc")
            if "wrong_account" in reasons:
                case.check(
                    (body["account_id"], body["genesis_hash"]) != (data["account_id"], data["genesis_hash"]),
                    "another account or genesis (wrong_account)",
                )
    with report.case(file, "verdicts") as case:
        case.equal(parse_codes, {"malformed", "unknown_field", "field_not_allowed"}, "the parse's refusals")
        case.equal(
            verdict_kinds,
            {"valid by service", "valid by member", "principal_unknown", "signer_unknown"} | WHY_VERIFIER_REFUSED,
            "every verdict of verify_control: valid by each kind of signer, each pending and each refusal reason",
        )

    CONTROL_BY_LABEL.clear()
    CONTROL_BY_LABEL.update(by_label)

    def check_state(case, state, fill, what):
        """A state (v2: one part per principal): its account, each part's
        device list (the file's account and genesis), its records (one to
        256 [record_id, digest, issued_at] triples, each id once, the
        revocation's record and the coverage's cover among them), an
        evicted floor only with the records full, one feed per origin in
        `order`, and each record: the SHA-256 of a record body of that
        principal with that id and its issued_at, or, for an id no record of
        the file has, of the record `fill`'s body under that id."""
        case.equal(state["v"], 2, f"{what}: v 2")
        case.equal((state["account_id"], state["genesis_hash"]), (data["account_id"], data["genesis_hash"]), f"{what}: the account")
        for principal, part in state["principals"].items():
            case.equal((part["account_id"], part["genesis_hash"]), (data["account_id"], data["genesis_hash"]), f"{what} {principal}: its device list")
            records = part["records"]
            ids = [record[0] for record in records]
            case.check(
                1 <= len(records) <= MAX_RECORD_IDS and len(set(ids)) == len(ids) and all(len(r) == 3 for r in records),
                f"{what} {principal}: 1 to {MAX_RECORD_IDS} [record_id, digest, issued_at], each id once",
            )
            for pin in [part.get("revoked_by"), part.get("coverage", {}).get("cover", {}).get("record_id")]:
                case.check(pin is None or pin in ids, f"{what} {principal}: its revocation's and cover's records kept")
            if "evicted_floor" in part:
                case.equal(len(records), MAX_RECORD_IDS, f"{what} {principal}: an evicted floor, its records full")
            case.check(sr_device_id(principal, "service:"), f"{what} {principal}: a service principal")
            at = part.get("hold_issued_at")
            case.check(
                (at is None or (isinstance(at, int) and 0 <= at <= SAFE_MAX)) and (at is not None or not part["held"]),
                f"{what} {principal}: hold_issued_at a safe integer, present whenever held",
            )
            case.check(part.get("interrupted", False) is False or "revoked_by" in part, f"{what} {principal}: interrupted only once revoked")
            case.check(all(len(feeds) == 1 for feeds in part.get("order", {}).values()), f"{what} {principal}: one feed per origin in order")
            copies, wrong = 0, []
            for record_id, digest, issued_at in records:
                texts = jcs_by_record_id.get((principal, record_id), set())
                if texts:
                    bodies = {sha256(t.encode()).hex(): json.loads(t) for t in texts}
                    case.check(
                        digest in bodies and bodies[digest]["issued_at"] == issued_at,
                        f"{what} {principal} {record_id[-4:]}: the SHA-256 and issued_at of a record body of that principal with that id",
                    )
                    continue
                body = dict(by_label[fill]["record"]["body"]) if fill in by_label else {}
                body["record_id"] = record_id
                copies += 1
                if body.get("principal") != principal or sha256(jcs(body).encode()).hex() != digest or body.get("issued_at") != issued_at:
                    wrong.append(record_id)
            if copies:
                case.check(
                    not wrong,
                    f"{what} {principal}: {copies} ids no record of the file has, each the SHA-256 and issued_at of {fill}'s body under that id"
                    + (f" (not: {', '.join(wrong)})" if wrong else ""),
                )

    def standing_of(state, principal):
        """What the state's part of `principal` has in force, as a step's
        `standing` writes it."""
        part = state["principals"].get(principal, {})
        out = {"held": part.get("held", False), "interrupted": part.get("interrupted", False)}
        if "revoked_by" in part:
            out["revoked"] = part["revoked_by"]
        if "coverage" in part:
            out["coverage"] = {"origin": part["coverage"]["origin"], "feed_id": part["coverage"]["feed_id"]}
        return out

    o1_seen = set()
    for sequence in data["sequences"]:
        with report.case(file, sequence["label"]) as case:
            for step in sequence["steps"]:
                case.check(step["record"] in by_label, f"{step['record']} is a record of the file")
                if "pos" in step:
                    pos = step["pos"]
                    case.equal(sorted(pos), ["feed_id", "feed_seq", "origin"], "a position {origin, feed_id, feed_seq}")
                    case.check((pos["origin"], pos["feed_id"]) in stations, "a position in a station's feed")
                standing = step["standing"]
                case.check(
                    {"held", "interrupted"} <= set(standing) <= {"held", "interrupted", "revoked", "coverage"}
                    and isinstance(standing["held"], bool) and isinstance(standing["interrupted"], bool),
                    "a standing {held, interrupted, revoked?, coverage?}",
                )
            fill = sequence.get("fill")
            if "initial" in sequence:
                case.check(fill in by_label, f"fill {fill} is a record of the file")
                check_state(case, sequence["initial"], fill, "initial")
                full = [len(part["records"]) for part in sequence["initial"]["principals"].values()]
                case.check(MAX_RECORD_IDS in full, "initial: a principal's records full")
            else:
                case.check(fill is None, "no fill without an initial state")
            check_state(case, sequence["state"], fill, "state")
            last = sequence["steps"][-1]
            principal = by_label[last["record"]]["record"]["body"]["principal"]
            case.equal(last["standing"], standing_of(sequence["state"], principal), "the last step's standing is the state's")
            check_why(case, sequence)
            counted_before = derive_bound(case, sequence)
            derive_verification(case, sequence, verdict_on, counted_before)
            o1_seen.update(derive_hold_time(case, sequence, counted_before))
    with report.case(file, "O1 coverage") as case:
        # The sequences must exercise the signed-time rule (O1), derived above.
        for kind, what in [
            ("tie", "a release issued at the hold's time, refused"),
            ("lift", "a release issued strictly after the hold, lifting it"),
            ("initial", "a hold's time from a stored initial state refusing a release"),
            ("another_feed", "a hold read from another feed than the release's refusing it"),
            ("no_position", "a hold read at no position refusing a release"),
            ("colliding_id", "a hold under a counted id (evidence) refusing a release"),
        ]:
            case.check(kind in o1_seen, what)

    answers = set()
    for snap in data["snapshots"]:
        with report.case(file, snap["label"]) as case:
            chain = snap["chain"]
            answers.add(derive_snapshot(case, snap, by_label, lambda label: verdict_on(label, chain), devices(chain)))
    with report.case(file, "snapshot codes") as case:
        case.check(
            answers == set(SNAPSHOT_CODES) | {"consistent"},
            "the snapshot cases give every inconsistency code and a consistent answer",
            f"got {sorted(answers)}",
        )


# check_snapshot_consistency's codes, in the order its checks run.
SNAPSHOT_CODES = [
    "invalid_retained", "invalid_record", "wrong_origin", "not_signed_anew", "not_candidate_feed",
    "cover_not_first", "uncovered_cover", "not_above_mark", "coverage_dropped", "stop_lost",
    "stop_not_resigned",
]


def snapshot_stops(labels, verdict, by_label):
    """The stops in force after the records `labels`, applied in order at
    the list's head with each record left pending applied again after the
    rest (no state machine): a service is revoked by its first valid
    `revoke`, and interrupted once revoked when any valid record of it
    carries an interrupt (a `revoke` with `interrupt_running`, or an
    `interrupt_running`). As each standing writes it: `{revoked,
    interrupted}`, only principals with one."""
    revoked, interrupting = {}, set()
    for label in labels:
        if verdict(label)["verdict"] != "valid":
            continue
        body = by_label[label]["record"]["body"]
        p, action = body["principal"], body["action"]
        if action == "revoke":
            revoked.setdefault(p, body["record_id"])
        if (action == "revoke" and body["interrupt_running"]) or action == "interrupt_running":
            interrupting.add(p)
    return {p: {"interrupted": p in interrupting, "revoked": by} for p, by in revoked.items()}


def derive_snapshot(case, snap, by_label, verdict, devices):
    """A snapshot case (Astation #114, items 2 and 6), derived: each
    record's verdict is control_verdict's on the case's list (`verdict`, by
    label; `devices`, that list). First the retained records:
    invalid_retained for the first that isn't valid (reason: the
    verdict's; index: its position in retained), a removed manager's stop
    excepted. Then record by record in publication order: invalid_record
    (not valid; reason: the verdict's), wrong_origin (a record naming
    another origin), not_signed_anew (a cover, hold or release whose wire
    record, body and sig, is a retained one's), not_candidate_feed (a
    record signed anew with the service's own key, signer = principal,
    naming another feed than the candidate; a current manager's stop may
    name any feed of the origin, and so may a retained revoke or
    interrupt_running carried unchanged, whoever signed it),
    cover_not_first (a covered principal's first record isn't its cover, or
    a hold or release before its principal's cover), uncovered_cover,
    not_above_mark (signed anew with the service's own key, issued at or
    below its principal's mark or with no mark). Then, at index the
    snapshot's length, cover_not_first for a covered principal with no
    cover; then coverage_dropped for a provisioned service (in sorted
    order) neither covered, nor revoked by a revoke of it the snapshot
    carries, nor removed from the device list at the head; then each
    effect of each retained revoke or interrupt_running (valid, or a
    removed manager's), in the retained order (the revocation, then the
    interrupt), not in force after the snapshot alone (snapshot_stops; an
    interrupt is due once its principal is revoked by a retained revoke or
    after the snapshot; one not yet due needs an interrupt_running of its
    principal in the snapshot, which a new host holds pending): stop_lost
    when that stop is valid at the head, stop_not_resigned (reason
    removed_manager) when a removed manager signed it, record_id that
    stop. The answer must be `expect`, and `in_force` the stops derived
    after the retained records, the snapshot alone and both in order; a
    host that read the old feed keeps every stop. Returns the answer's
    code, or `consistent`."""
    got = snapshot_answer(case, snap, by_label, verdict, devices)
    case.equal(got, snap["expect"], "the answer, derived from the verdicts, the feeds, the marks and the effects")
    in_force = {
        "retained": snapshot_stops(snap["retained"], verdict, by_label),
        "snapshot": snapshot_stops(snap["snapshot"], verdict, by_label),
        "snapshot_over_retained": snapshot_stops(snap["retained"] + snap["snapshot"], verdict, by_label),
    }
    case.equal(in_force, snap["in_force"], "in_force: the stops after the retained records, the snapshot alone and both")
    kept = all(in_force["snapshot_over_retained"].get(p) == s for p, s in in_force["retained"].items())
    case.check(kept, "a host that read the old feed keeps every stop it had")
    return got.get("code", "consistent")


def snapshot_answer(case, snap, by_label, verdict, devices):
    """check_snapshot_consistency's answer for a snapshot case
    (derive_snapshot's rules). `by_label` holds the records, `verdict` gives
    each one's verdict on the case's list by its label, `devices` is that
    list."""
    covered, marks = set(snap["covered"]), snap["marks"]
    case.equal(sorted(covered), snap["covered"], "covered: sorted, each once")
    provisioned = snap["provisioned"]
    case.equal(sorted(set(provisioned)), provisioned, "provisioned: sorted, each once")
    case.check(all(sr_device_id(p, "service:") for p in provisioned), "provisioned: service principals")

    def removed(principal):
        member = devices.members.get(principal[len("service:"):])
        return member is not None and member["status"] == "removed"

    def at(index, code, body=None, principal=None, reason=None, effect=None):
        out = {"consistent": False, "index": index, "code": code}
        if body is not None:
            out["record_id"] = body["record_id"]
        if principal is not None:
            out["principal"] = principal
        if reason is not None:
            out["reason"] = reason
        if effect is not None:
            out["effect"] = effect
        return out

    for i, label in enumerate(snap["retained"]):
        v = verdict(label)
        if v["verdict"] != "valid" and v.get("reason") != "removed_manager":
            body = by_label[label]["record"]["body"]
            return at(i, "invalid_retained", body, body["principal"], v.get("reason"))
    seen, covers = set(), set()
    for i, label in enumerate(snap["snapshot"]):
        body = by_label[label]["record"]["body"]
        p, action = body["principal"], body["action"]
        v = verdict(label)
        if v["verdict"] != "valid":
            return at(i, "invalid_record", body, p, v.get("reason"))
        # A retained record carried as it is: the same wire record, body
        # and sig. A retained stop so carried is no record signed anew,
        # whoever signed it; a cover, hold or release must be signed anew.
        stop = action in ("revoke", "interrupt_running")
        retained = any(by_label[r]["record"] == by_label[label]["record"] for r in snap["retained"])
        anew = body["signer"] == p and not (stop and retained)
        if body["origin"] != snap["origin"]:
            return at(i, "wrong_origin", body, p)
        if retained and not stop:
            return at(i, "not_signed_anew", body, p)
        if anew and body["feed_id"] != snap["candidate_feed_id"]:
            return at(i, "not_candidate_feed", body, p)
        first = p not in seen
        seen.add(p)
        if (first and action != "cover" and p in covered) or (action in ("hold", "release") and p not in covers):
            return at(i, "cover_not_first", body, p)
        if action == "cover" and p not in covered:
            return at(i, "uncovered_cover", body, p)
        if anew and (p not in marks or body["issued_at"] <= marks[p]):
            return at(i, "not_above_mark", body, p)
        if action == "cover":
            covers.add(p)
    end = len(snap["snapshot"])
    for p in sorted(covered - covers):
        return at(end, "cover_not_first", principal=p)
    # A provisioned service stops needing a cover only at a revoke of it
    # the snapshot carries (each verified at the head by now) or its
    # removal at the head.
    for p in provisioned:
        revoked_here = any(
            by_label[l]["record"]["body"]["principal"] == p and by_label[l]["record"]["body"]["action"] == "revoke"
            for l in snap["snapshot"]
        )
        if p not in covered and not revoked_here and not removed(p):
            return at(end, "coverage_dropped", principal=p)
    fresh = snapshot_stops(snap["snapshot"], verdict, by_label)
    revoked = {
        by_label[r]["record"]["body"]["principal"]
        for r in snap["retained"]
        if by_label[r]["record"]["body"]["action"] == "revoke"
    }
    for label in snap["retained"]:
        body = by_label[label]["record"]["body"]
        p, action = body["principal"], body["action"]
        if action not in ("revoke", "interrupt_running"):
            continue
        valid = verdict(label)["verdict"] == "valid"
        code, reason = ("stop_lost", None) if valid else ("stop_not_resigned", "removed_manager")
        has = fresh.get(p)
        revokes = action == "revoke"
        interrupts = action == "interrupt_running" or (revokes and body["interrupt_running"])
        if revokes and has is None:
            return at(end, code, body, p, reason, "revocation")
        # Due once its principal is revoked: then in force. Not yet due,
        # it waits pending on a host that read the old feed, so the
        # snapshot must hold an interrupt_running of that principal.
        due = revokes or p in revoked or has is not None
        if due:
            kept = has is not None and has["interrupted"]
        else:
            kept = any(
                by_label[s]["record"]["body"]["principal"] == p
                and by_label[s]["record"]["body"]["action"] == "interrupt_running"
                for s in snap["snapshot"]
            )
        if interrupts and not kept:
            return at(end, code, body, p, reason, "interrupt")
    return {"consistent": True}


# Applied::why's codes (host-work-v1 §11.1), by what they explain.
WHY_PENDING = {"principal_unknown", "signer_unknown", "list_frozen", "not_revoked"}
WHY_VERIFIER_REFUSED = {"wrong_account", "bad_signature", "key_mismatch", "signer_not_allowed", "removed_manager", "not_a_service"}
WHY_STATE_REFUSED = {"order", "after_revoke", "not_newer", "not_after_hold"}
WHY_EVIDENCE = WHY_VERIFIER_REFUSED | {"collision", "possible_replay"}
WHY_CODES = WHY_PENDING | WHY_VERIFIER_REFUSED | WHY_STATE_REFUSED | {"collision", "possible_replay"}


def check_why(case, sequence):
    """Each step's `expect.why`: one of the codes, present exactly when the
    record is pending or refused or kept as evidence, and of the kind its
    result says (pending: a wait; refused as evidence: the verifier's
    reason, a collision or a possible replay; refused otherwise: order,
    after a revoke, not newer, or a list of another account; counted as
    evidence: a collision)."""
    bad = []
    for i, step in enumerate(sequence["steps"], 1):
        expect = step["expect"]
        result, evidence, why = expect["result"], expect["evidence"], expect.get("why")
        # Each effect not in force says the record's why; one in force says
        # nothing (O5).
        for e in expect["effects"]:
            not_in_force = e["result"] in ("pending", "refused")
            if e.get("why") != (why if not_in_force else None) or (not_in_force and why is None):
                bad.append(i)
        explains = result in ("pending", "refused") or evidence
        if (why is not None) != explains or (why is not None and why not in WHY_CODES):
            bad.append(i)
        elif result == "pending" and why not in WHY_PENDING:
            bad.append(i)
        elif result == "refused" and evidence and why not in WHY_EVIDENCE:
            bad.append(i)
        elif result == "refused" and not evidence and why not in WHY_STATE_REFUSED | {"wrong_account"}:
            bad.append(i)
        elif result in ("applied", "duplicate") and evidence and why != "collision":
            bad.append(i)
    case.check(
        not bad,
        "every step's why: a code of its kind, present exactly when pending, refused or evidence, "
        "and on each effect exactly when it isn't in force"
        + (f" (not: steps {sorted(set(bad))})" if bad else ""),
    )


def pins_of(part):
    """The record ids a part never evicts: its revocation's, its cover's."""
    return {part.get("revoked_by"), part.get("coverage", {}).get("cover", {}).get("record_id")} - {None}


def derive_bound(case, sequence):
    """The bound, derived from the file alone (no state machine): per
    principal, the counted ids start as `initial`'s and gain each step's id
    that counted (`applied` or `duplicate`, not evidence) and wasn't counted
    yet, in step order; past MAX_RECORD_IDS the oldest id that isn't pinned
    (the revocation's record, the coverage's cover, at the start or the
    end) is evicted and raises the evicted floor to its issued_at. The final
    records (in order) and `evicted_floor` must be what that gives, the
    ids gone (initial + counted) - final, and a cover or release of a
    principal not revoked, its id not counted then and issued no later than
    the floor then, must be `refused` as evidence with `why`
    `possible_replay`, and only those.

    Its limits: the pins are static (the initial and final states'
    revocation and cover records, not the ones in force at each step,
    which only matters were a pin to change during an eviction), and it
    takes each step's result as written: which records verification
    refuses or keeps pending is derive_verification's, and that a frozen
    list comes before the floor is outside it (the Rust runner and the
    suites check that)."""
    initial = sequence.get("initial", {}).get("principals", {})
    final = sequence["state"]["principals"]
    ids, issued, floor, revoked, pins, evicted = {}, {}, {}, {}, {}, {}

    def start(principal):
        part = initial.get(principal, {})
        ids[principal] = [r[0] for r in part.get("records", [])]
        for r in part.get("records", []):
            issued[(principal, r[0])] = r[2]
        floor[principal] = part.get("evicted_floor")
        revoked[principal] = "revoked_by" in part
        pins[principal] = pins_of(part) | pins_of(final.get(principal, {}))
        evicted[principal] = []

    for principal in set(initial) | set(final):
        start(principal)
    wrong, counted_before = [], []
    for i, step in enumerate(sequence["steps"], 1):
        body = by_label_of(step["record"])["record"]["body"]
        principal, rid, expect = body["principal"], body["record_id"], step["expect"]
        if principal not in ids:
            start(principal)
        counted_before.append(rid in ids[principal])
        guarded = (
            body["action"] in ("cover", "release")
            and not revoked[principal]
            and rid not in ids[principal]
            and floor[principal] is not None
            and body["issued_at"] <= floor[principal]
        )
        replay = expect.get("why") == "possible_replay"
        if guarded != replay or (guarded and (expect["result"], expect["evidence"]) != ("refused", True)):
            wrong.append(i)
        counted = expect["result"] in ("applied", "duplicate") and not expect["evidence"]
        if counted and body["action"] == "revoke":
            revoked[principal] = True
        if counted and rid not in ids[principal]:
            ids[principal].append(rid)
            issued[(principal, rid)] = body["issued_at"]
            if len(ids[principal]) > MAX_RECORD_IDS:
                victim = next(x for x in ids[principal] if x not in pins[principal])
                ids[principal].remove(victim)
                evicted[principal].append(victim)
                at = issued[(principal, victim)]
                floor[principal] = at if floor[principal] is None else max(floor[principal], at)
    case.check(
        not wrong,
        "each guarded step (an unrevoked principal's cover or release, its id not counted, issued no later than the floor) "
        "is refused as evidence with why possible_replay, and only those" + (f" (not: steps {wrong})" if wrong else ""),
    )
    for principal, want in sorted(ids.items()):
        part = final.get(principal, {})
        got = [r[0] for r in part.get("records", [])]
        # This equality is what asserts each eviction took the oldest id not
        # pinned: `want` was built by evicting exactly those.
        case.equal(got, want, f"{principal}: the final records, oldest first, as the steps count and evict (oldest unpinned first)")
        case.equal(part.get("evicted_floor"), floor[principal], f"{principal}: evicted_floor, the newest issued_at evicted")
        begin = [r[0] for r in initial.get(principal, {}).get("records", [])]
        added = [
            by_label_of(st["record"])["record"]["body"]["record_id"]
            for st in sequence["steps"]
            if by_label_of(st["record"])["record"]["body"]["principal"] == principal
            and st["expect"]["result"] in ("applied", "duplicate")
            and not st["expect"]["evidence"]
        ]
        # An id evicted and counted again is in the final records.
        gone = set(evicted[principal]) - set(got)
        case.equal(sorted(set(begin + added) - set(got)), sorted(gone), f"{principal}: the ids gone are (initial + counted) - final")
    return counted_before


def derive_hold_time(case, sequence, counted_before):
    """O1, derived from the file alone (no state machine): per principal,
    the hold's time starts as `initial`'s `hold_issued_at` and becomes the
    newest `issued_at` of every hold step that holds or finds the principal
    held (`applied` or `duplicate`, evidence or not: a hold under a counted
    id still applies) while it isn't revoked. Each release that reaches the
    rule (its principal held and not revoked, and not refused for anything
    else: pending, a verifier's reason, a possible replay, a collision or
    feed order) must lift the hold (`applied`) exactly when its `issued_at`
    is strictly greater than that time, and otherwise be `refused` with
    `why` `not_after_hold`, no evidence; no other step has that `why`. The
    final state's `hold_issued_at` must be the time derived.

    A hold whose record id is counted already (`counted_before`, from
    derive_bound) and isn't evidence is the same body replayed: a
    `duplicate` that holds nothing and records no time. One under a counted
    id with another body (evidence, a collision) applies as a stop.

    Returns what the sequence exercised, for the file's coverage: a `tie`
    refused, a `lift` after a known time, and a release refused by a time
    that came from `initial`, or from a hold read from `another_feed` than
    the release's, at `no_position`, or under a `colliding_id`.

    Its limits, as derive_bound's: each step's feed order is taken as
    written (the Rust runner and the suites check it)."""
    initial = sequence.get("initial", {}).get("principals", {})
    final = sequence["state"]["principals"]
    time, held, revoked, source = {}, {}, {}, {}
    seen = set()

    def start(principal):
        part = initial.get(principal, {})
        time[principal] = part.get("hold_issued_at")
        held[principal] = part.get("held", False)
        revoked[principal] = "revoked_by" in part
        source[principal] = "initial" if time[principal] is not None else None

    for principal in set(initial) | set(final):
        start(principal)
    other_refusals = WHY_PENDING | WHY_VERIFIER_REFUSED | {"possible_replay", "collision", "order"}
    wrong, reached = [], 0
    for i, step in enumerate(sequence["steps"], 1):
        body = by_label_of(step["record"])["record"]["body"]
        principal, expect = body["principal"], step["expect"]
        if principal not in time:
            start(principal)
        why = expect.get("why")
        in_force = expect["result"] in ("applied", "duplicate")
        action = body["action"]
        replay = counted_before[i - 1] and not expect["evidence"]
        if action == "hold" and in_force and not revoked[principal] and not replay:
            at = time[principal]
            if at is None or body["issued_at"] > at:
                time[principal] = body["issued_at"]
                source[principal] = step
            held[principal] = True
            if why == "not_after_hold":
                wrong.append(i)
        elif action == "release" and held[principal] and not revoked[principal] and why not in other_refusals:
            reached += 1
            at = time[principal]
            lifts = at is None or body["issued_at"] > at
            if lifts and expect["result"] != "applied":
                wrong.append(i)
            if not lifts and (expect["result"], expect["evidence"], why) != ("refused", False, "not_after_hold"):
                wrong.append(i)
            if expect["result"] == "applied":
                held[principal] = False
            if lifts and at is not None:
                seen.add("lift")
            if not lifts:
                if body["issued_at"] == at:
                    seen.add("tie")
                by = source[principal]
                if by == "initial":
                    seen.add("initial")
                elif by is not None:
                    if by["expect"]["evidence"]:
                        seen.add("colliding_id")
                    if "pos" not in by:
                        seen.add("no_position")
                    elif "pos" in step and (by["pos"]["origin"], by["pos"]["feed_id"]) != (step["pos"]["origin"], step["pos"]["feed_id"]):
                        seen.add("another_feed")
        elif why == "not_after_hold":
            wrong.append(i)
        if action == "revoke" and any(
            e["effect"] == "revocation" and e["result"] in ("applied", "duplicate") for e in expect["effects"]
        ):
            revoked[principal] = True
    case.check(
        not wrong,
        f"{reached} releases reach the signed-time rule: each lifts the hold exactly when issued after every hold verified before it, "
        "else is refused with why not_after_hold (no other step has it)" + (f" (not: steps {wrong})" if wrong else ""),
    )
    for principal in sorted(time):
        case.equal(
            final.get(principal, {}).get("hold_issued_at"),
            time[principal],
            f"{principal}: hold_issued_at, the newest issued_at of every hold verified while not revoked",
        )
    return seen


def derive_verification(case, sequence, verdict_on, counted_before):
    """Each step's record verified on the step's list (control_verdict on
    log L and the step's chain), as a state takes it: a record it counted
    already under that id with that very body is a `duplicate`, nothing
    verified (`counted_before`, from derive_bound, and the digest the id
    counted with); else one the verifier holds pending is `pending` with
    its reason and no evidence, one it refuses is `refused` as evidence
    with its reason, and a valid one carries no reason of the verifier's.
    No list of the vectors' steps is frozen, and each is the state's own
    account's."""
    counted = {}
    for principal, part in sequence.get("initial", {}).get("principals", {}).items():
        for record_id, digest, _ in part["records"]:
            counted[(principal, record_id)] = digest
    verifier_reasons = WHY_VERIFIER_REFUSED | {"principal_unknown", "signer_unknown"}
    wrong = []
    for i, step in enumerate(sequence["steps"], 1):
        body = by_label_of(step["record"])["record"]["body"]
        key, digest = (body["principal"], body["record_id"]), sha256(jcs(body).encode()).hex()
        expect = step["expect"]
        got = (expect["result"], expect["evidence"], expect.get("why"))
        verdict = verdict_on(step["record"], step["chain"])
        if counted_before[i - 1] and counted.get(key) == digest:
            ok = got == ("duplicate", False, None)
        elif verdict["verdict"] == "pending":
            ok = got == ("pending", False, verdict["reason"])
        elif verdict["verdict"] == "refused":
            ok = got == ("refused", True, verdict["reason"])
        else:
            ok = got[2] not in verifier_reasons
        if not ok:
            wrong.append(i)
        if got[0] in ("applied", "duplicate") and not got[1] and not counted_before[i - 1]:
            counted[key] = digest
    case.check(
        not wrong,
        "each step's record verified on its list: pending with the verifier's reason, refused as evidence with it, "
        "or valid and carrying none (a counted record replayed: a duplicate)" + (f" (not: steps {wrong})" if wrong else ""),
    )


# ------------------------------------------------ r9-control-ack-* fixtures


def report_id(kind, account_id, genesis_hash, principal, integration_id, host=None):
    """A Station report's id (host-work-v1 §11.4): `<kind>:` + hex SHA-256 of
    enc(["atem-station-report-id-v1", kind, account_id, genesis_hash (32 raw
    bytes), principal, integration_id, host]), without the host for
    `revoked`."""
    fields = ["atem-station-report-id-v1", kind, account_id, unhex(genesis_hash), principal, integration_id]
    if host is not None:
        fields.append(host)
    return f"{kind}:{sha256(enc(fields)).hex()}"


def ids_in(step):
    """Every report id a step names."""
    out = list(step.get("made", []))
    for intent in step.get("expect_report", []):
        out.append(intent["report_id"])
        out += intent["not_before"]
    if "confirm" in step:
        out.append(step["confirm"])
    failure = step.get("report_failure", {})
    if "report_id" in failure:
        out.append(failure["report_id"])
    for alert in failure.get("alerts", []) + step.get("alerts", []):
        out += [alert["report_id"]] if "report_id" in alert else alert.get("dropped", [])
    out += step.get("expect_refused", []) + step.get("expect_dropped", []) + step.get("expect_portal", [])
    if "replica" in step:
        out += ids_in(step["replica"])
    return out


def flat_steps(steps):
    """Every step, a branch's inside it (in order) included."""
    for step in steps:
        yield step
        yield from flat_steps(step.get("branch", []))


def check_control_ack(file, data, report, context):
    """A Station acknowledgment fixture (test 48): its device list is log
    L's, its records and integrations are the control vectors', every ack
    claims its link's association at the Station's origin and names records
    of the vectors, and every report id it names is one of its reports',
    recomputed here: each expected report's id from its own kind,
    integration and host; each `expect_counts`, the ledger's counts
    (derive_counts); and every report each step makes, what the Station
    sends at each `expect_report`, and each start (derive_reports). A
    `branch` is another history from the committed state, checked as one
    and kept apart."""
    mlog = context["membership_log"]
    control = context["host_work_control"]
    records = {v["label"]: v["record"]["body"] for v in control["records"]}
    principal_of = {}
    for body in records.values():
        integration = body.get("about", {}).get("integration_id")
        if integration is not None:
            principal_of.setdefault(integration, set()).add(body["principal"])
    setup = data["setup"]
    station = setup["station"]
    account, genesis = station["account_id"], station["genesis_hash"]

    with report.case(file, "setup") as case:
        case.equal((account, genesis), (mlog["account_id"], mlog["genesis_hash"]), "the station's device list is log L")
        case.equal(setup["records"], "r9-vectors-host-work-control", "records from the control vectors")
        for integration, principal in setup["integrations"].items():
            case.check(
                principal in principal_of.get(integration, set()),
                f"{integration} is an integration of {principal} in the vectors",
            )
        for name, link in setup["links"].items():
            case.equal((link["account_id"], link["genesis_hash"], link["host_id"]), (account, genesis, name), f"link {name}")

    # Every report this fixture's Station can make, by id.
    known = {}
    for integration, principal in setup["integrations"].items():
        known[report_id("revoked", account, genesis, principal, integration)] = ("revoked", integration, None)
        for host in setup["links"]:
            rid = report_id("revocation_applied", account, genesis, principal, integration, host)
            known[rid] = ("revocation_applied", integration, host)

    with report.case(file, "report ids") as case:
        steps = list(flat_steps(data["steps"]))
        named = [rid for step in steps for rid in ids_in(step)]
        unknown = sorted({rid for rid in named if rid not in known})
        case.check(not unknown, f"{len(set(named))} distinct report ids, each one of the station's reports", f"unknown {unknown}")
        intents = [intent for step in steps for intent in step.get("expect_report", [])]
        for intent in intents:
            r = intent["report"]
            host = r.get("host") if r["kind"] == "revocation_applied" else None
            principal = setup["integrations"].get(r["integration_id"], "")
            want = report_id(r["kind"], account, genesis, principal, r["integration_id"], host)
            case.check(intent["report_id"] == want, "", f"{r['kind']} {host or ''}: got {intent['report_id']}, want {want}")
            if r["kind"] == "revocation_applied":
                case.check(
                    any(b["record_id"] == r["record_id"] and b["principal"] == principal for b in records.values()),
                    "",
                    f"{r['record_id']} is no record of {principal}",
                )
            else:
                case.check(r["outcome"] in ("all_applied", "deadline_passed"), "", f"outcome {r['outcome']}")
                case.check((r["outcome"] == "all_applied") == (r["pending_hosts"] == []), "", "all_applied exactly when no host is pending")
        case.done = [d for d in case.done if d]
        case.check(True, f"{len(intents)} expected reports: each id recomputed from its kind, integration and host")
        if intents:
            case.check(True, "each revocation_applied names a record of the principal; all_applied exactly when no host is pending")

    with report.case(file, "acks and records") as case:
        acks, labels = [], []

        def collect(step):
            if "control_record" in step:
                labels.append(step["control_record"])
            if "control_ack" in step:
                acks.append(step)
            if "replica" in step:
                collect(step["replica"])
            for inner in step.get("either_order", []) + step.get("branch", []):
                collect(inner)

        for step in data["steps"]:
            collect(step)
        missing = sorted({label for label in labels if label not in records})
        case.check(not missing, f"{len(labels)} records, each a control vector", f"not vectors: {missing}")
        ids = {b["record_id"] for b in records.values()}
        bad = []
        for step in acks:
            a = step["control_ack"]
            link = setup["links"][step["link"]]
            claim = (a["account_id"], a["genesis_hash"], a["host_id"], a["host_trust_gen"])
            own = (link["account_id"], link["genesis_hash"], link["host_id"], link["host_trust_gen"])
            if claim != own and step.get("refused") != "not_the_link":
                bad.append(f"{step['link']}'s ack claims another association")
            if a["origin"] != station["origin"]:
                bad.append(f"{step['link']}'s ack names another origin")
            if not all(r.get("record_id", "") in ids for r in a["results"]):
                bad.append(f"{step['link']}'s ack names a record outside the vectors")
        case.check(not bad, f"{len(acks)} acks: each claims its link's association (or is refused not_the_link), at the station's origin, naming records of the vectors", "; ".join(bad))

    if any("expect_counts" in step for step in flat_steps(data["steps"])):
        with report.case(file, "counts") as case:
            derive_counts(case, data, records)

    with report.case(file, "reports") as case:
        derive_reports(case, data, records)


# A count's effect, in the ledger's order: the revocation before the interrupt.
COUNT_EFFECTS = {"revocation": 0, "interrupt": 1}


def derive_counts(case, data, records):
    """The ledger's counts (its state's `done`), derived from the steps
    alone (no ledger): the Station tracks each `revoke` and
    `interrupt_running` it records (once per record_id), and each ack it
    takes (not refused, committed) counts, for the link's host, every
    effect of a tracked record whose result is `applied` or `duplicate`,
    once per principal, effect and host, through the first record that said
    so; a cover, hold or release, a pending or refused result, the cursor
    and the feed the ack names count nothing. A `replica` step counts once,
    a step with `commit: false` not at all, a restart keeps what was
    committed. Each `expect_counts` must be those counts, sorted by
    principal, effect (revocation first) and host."""
    hosts = {name: link["host_id"] for name, link in data["setup"]["links"].items()}
    tracked, counts, wrong = {}, {}, []

    def apply(step):
        if step.get("commit") is False:
            return
        if "control_record" in step:
            body = records[step["control_record"]]
            if body["action"] in ("revoke", "interrupt_running"):
                tracked.setdefault(body["record_id"], body["principal"])
        if "control_ack" in step and "refused" not in step:
            host = hosts[step["link"]]
            for result in step["control_ack"]["results"]:
                if result.get("record_id") not in tracked:
                    continue
                principal = tracked[result["record_id"]]
                for e in result["effects"]:
                    if e["result"] in ("applied", "duplicate"):
                        counts.setdefault((principal, e["effect"], host), result["record_id"])
        if "replica" in step:
            apply(step["replica"])
        for inner in step.get("either_order", []):
            apply(inner)

    checked = 0

    def run(steps, where):
        nonlocal tracked, counts, checked
        for i, step in enumerate(steps, 1):
            apply(step)
            if "branch" in step:
                # Another history: nothing of it reaches this one.
                saved = (dict(tracked), dict(counts))
                run(step["branch"], f"{where}{i}.")
                tracked, counts = saved
            if "expect_counts" in step:
                checked += 1
                keys = sorted(counts, key=lambda k: (k[0], COUNT_EFFECTS[k[1]], k[2]))
                want = [
                    {"effect": effect, "host": host, "principal": principal, "record_id": counts[(principal, effect, host)]}
                    for principal, effect, host in keys
                ]
                if step["expect_counts"] != want:
                    wrong.append(f"{where}{i}")

    run(data["steps"], "")
    case.check(
        not wrong,
        f"{checked} expect_counts: each the counts derived from the records tracked and the acks taken, per principal, effect and host, through the first record that said so"
        + (f" (not: steps {wrong})" if wrong else ""),
    )


REVOCATION_DEADLINE_MS = 24 * 60 * 60 * 1000
REVOCATION_START_SLACK_MS = 60 * 60 * 1000
MAX_SAFE_INTEGER = 2**53 - 1


def derive_reports(case, data, records):
    """Every report the Station makes, and what it sends, derived from the
    steps alone (no ledger; host-work-v1 §11.4, "Reports"). The Station's
    own first `revoke` of a principal (signed with its key, not a member's)
    starts its revocation, covering the step's hosts, at min(revoked_at_ms,
    issued_at + 1 hour), or at its issued_at with no revoked_at_ms (no
    authenticated original time: late, never early); a learned original
    time lowers the start, after the final too, where it makes nothing
    (`learn_revoked_at`; refused `unknown_revocation` without an own revoke,
    `malformed` above 2^53 - 1). Every record, ack, learn and tick first
    makes the final of each revocation whose start + 24 hours its time
    reached. A covered host is reported (`revocation_applied`, naming the
    record) at its first `applied` or `duplicate` (any record of the
    principal) once the own revoke is recorded, and at the own revoke for
    the hosts counted before it, in host order; the revocation is
    `all_applied` once every covered host is counted. A final names in
    `not_before` the reports of the covered hosts counted when it is made
    (sorted), the others as `pending_hosts`. A learn or a tick makes no
    per-host report. Each step's `made` is exactly the reports derived for
    it, in order; each `expect_report` exactly what the Station sends now
    (for each principal its earliest report not settled, once every report
    its `not_before` names is settled; nothing while reporting is
    stopped), every report it confirms or fails one of those; each
    `expect_start`, `expect_refused`, `expect_dropped` and `expect_stopped`
    the derived one. A `replica` step counts once, a step with `commit:
    false` not at all, `either_order` gives the same state and reports in
    both orders (the first kept), and a `branch` is another history, kept
    apart."""
    setup = data["setup"]
    station = setup["station"]
    account, genesis = station["account_id"], station["genesis_hash"]
    hosts = {name: link["host_id"] for name, link in setup["links"].items()}
    wrong, made_count, checked = [], 0, 0

    def fresh():
        # tracked: record_id -> principal; counted: (principal, host) -> the
        # record that first said so; revs: principal -> {integration,
        # covered, start, final}; pending: the intents not settled, in the
        # order made, each with its principal.
        return {
            "tracked": {}, "counted": {}, "revs": {}, "pending": [], "refused": set(),
            "dropped": {}, "stopped": None, "client_id": setup.get("report_client_id"),
        }

    def copy(st):
        out = dict(st)
        out.update(
            tracked=dict(st["tracked"]), counted=dict(st["counted"]), pending=list(st["pending"]),
            revs={p: dict(r) for p, r in st["revs"].items()}, refused=set(st["refused"]), dropped=dict(st["dropped"]),
        )
        return out

    def applied_id(st, principal, host):
        return report_id("revocation_applied", account, genesis, principal, st["revs"][principal]["integration"], host)

    def make(st, principal, rid, report, not_before, made):
        st["pending"].append((principal, {"not_before": not_before, "report": report, "report_id": rid}))
        made.append(rid)

    def report_applied(st, principal, host, made):
        r = st["revs"][principal]
        report = {"host": host, "integration_id": r["integration"], "kind": "revocation_applied", "record_id": st["counted"][(principal, host)]}
        make(st, principal, applied_id(st, principal, host), report, [], made)

    def finish(st, principal, made):
        r = st["revs"][principal]
        done = [h for h in sorted(r["covered"]) if (principal, h) in st["counted"]]
        pending = [h for h in sorted(r["covered"]) if (principal, h) not in st["counted"]]
        r["final"] = ("deadline_passed", pending) if pending else ("all_applied", [])
        report = {"integration_id": r["integration"], "kind": "revoked", "outcome": r["final"][0], "pending_hosts": pending}
        rid = report_id("revoked", account, genesis, principal, r["integration"])
        make(st, principal, rid, report, sorted(applied_id(st, principal, h) for h in done), made)

    def when_all_applied(st, principal, made):
        r = st["revs"][principal]
        if r["final"] is None and all((principal, h) in st["counted"] for h in r["covered"]):
            finish(st, principal, made)

    def pass_deadlines(st, now, made):
        for principal in sorted(st["revs"]):
            r = st["revs"][principal]
            if r["final"] is None and now >= r["start"] + REVOCATION_DEADLINE_MS:
                finish(st, principal, made)

    def transition(st, step, now, where):
        """The state after an input step, and the reports it made; None when
        the step is refused (nothing changes)."""
        if "refused" in step:
            if "learn_revoked_at" in step:
                at, principal = step["revoked_at_ms"], step["learn_revoked_at"]
                code = "malformed" if at > MAX_SAFE_INTEGER else None if principal in st["revs"] else "unknown_revocation"
                if code != step["refused"]:
                    wrong.append(f"{where}: refused {code}, not {step['refused']}")
            return None
        st, made = copy(st), []
        pass_deadlines(st, now, made)
        if "control_record" in step:
            body = records[step["control_record"]]
            effects = {"revoke": ["revocation"], "interrupt_running": ["interrupt"]}.get(body["action"])
            if effects is not None and body["record_id"] not in st["tracked"]:
                principal = body["principal"]
                st["tracked"][body["record_id"]] = principal
                own = not body["signer"].startswith("member:")
                if own and "revocation" in effects and principal not in st["revs"]:
                    issued = body["issued_at"]
                    start = min(step.get("revoked_at_ms", issued), issued + REVOCATION_START_SLACK_MS)
                    covered = set(step["covered_hosts"])
                    st["revs"][principal] = {"integration": body["about"]["integration_id"], "covered": covered, "start": start, "final": None}
                    for host in sorted(covered):
                        if (principal, host) in st["counted"]:
                            report_applied(st, principal, host, made)
                    when_all_applied(st, principal, made)
                    pass_deadlines(st, now, made)
        elif "control_ack" in step:
            host = hosts[step["link"]]
            for result in step["control_ack"]["results"]:
                principal = st["tracked"].get(result.get("record_id"))
                if principal is None:
                    continue
                for e in result["effects"]:
                    if e["effect"] == "revocation" and e["result"] in ("applied", "duplicate"):
                        if (principal, host) not in st["counted"]:
                            st["counted"][(principal, host)] = result["record_id"]
                            r = st["revs"].get(principal)
                            if r is not None and host in r["covered"]:
                                report_applied(st, principal, host, made)
                                when_all_applied(st, principal, made)
        elif "learn_revoked_at" in step:
            r = st["revs"].get(step["learn_revoked_at"])
            if r is None:
                wrong.append(f"{where}: a learn with no own revoke is refused unknown_revocation")
            elif step["revoked_at_ms"] > MAX_SAFE_INTEGER:
                wrong.append(f"{where}: a learn above 2^53 - 1 is refused malformed")
            else:
                # After the final too, where it makes nothing.
                r["start"] = min(r["start"], step["revoked_at_ms"])
                pass_deadlines(st, now, made)
        return st, made

    def offered(st):
        """What the Station sends now: per principal its earliest report not
        settled, once what its `not_before` names is settled."""
        if st["stopped"] is not None:
            return []
        waiting = {intent["report_id"] for _, intent in st["pending"]}
        seen, out = set(), []
        for principal, intent in st["pending"]:
            if principal in seen:
                continue
            seen.add(principal)
            if not any(rid in waiting for rid in intent["not_before"]):
                out.append(intent)
        return out

    def settle(st, rid):
        before = len(st["pending"])
        st["pending"] = [(p, i) for p, i in st["pending"] if i["report_id"] != rid]
        return len(st["pending"]) != before

    def sendable(st, rid, at):
        if not any(i["report_id"] == rid for i in offered(st)):
            wrong.append(f"{at}: {rid} is not sendable")

    def answer_of(status):
        if status == "no_answer" or status in (401, 408, 429) or 500 <= status <= 599:
            return "retry"
        return {200: "confirm", 403: "stop_reporting"}.get(status, "refuse")

    def run(st, now, steps, where):
        nonlocal made_count, checked
        for i, step in enumerate(steps, 1):
            at = f"{where}{i}"
            inputs = ("control_record", "control_ack", "learn_revoked_at", "tick")
            if any(k in step for k in inputs) or "replica" in step:
                inner = step.get("replica", step)
                t = transition(st, inner, now, at)
                if t is None:
                    continue
                if inner["made"] != t[1]:
                    wrong.append(f"{at}: made {inner['made']}, derived {t[1]}")
                made_count += len(t[1])
                if inner.get("commit") is not False:
                    st = t[0]
            elif "either_order" in step:
                def both(first, second):
                    after, made = transition(st, first, now, at)
                    after, more = transition(after, second, now, at)
                    return after, made + more

                x, y = step["either_order"]
                (s1, m1), (s2, m2) = both(x, y), both(y, x)
                if s1 != s2 or m1 != m2:
                    wrong.append(f"{at}: the two orders differ")
                if step["made"] != m1:
                    wrong.append(f"{at}: made {step['made']}, derived {m1}")
                made_count += len(m1)
                st = s1
            elif "branch" in step:
                run(copy(st), now, step["branch"], f"{at}.")
            elif "advance_ms" in step:
                now += step["advance_ms"]
            elif "expect_start" in step:
                checked += 1
                starts = {p: r["start"] for p, r in st["revs"].items()}
                if step["expect_start"] != starts:
                    wrong.append(f"{at}: starts {step['expect_start']}, derived {starts}")
            elif "expect_report" in step:
                checked += 1
                if step["expect_report"] != offered(st):
                    wrong.append(f"{at}: sends {step['expect_report']}, derived {offered(st)}")
            elif "confirm" in step:
                sendable(st, step["confirm"], at)
                st = copy(st)
                settle(st, step["confirm"])
            elif "report_failure" in step:
                f = step["report_failure"]
                sendable(st, f["report_id"], at)
                answer = answer_of(f["status"])
                if answer != f["answer"]:
                    wrong.append(f"{at}: status {f['status']} is {answer}, not {f['answer']}")
                st = copy(st)
                if answer == "refuse" and settle(st, f["report_id"]):
                    st["refused"].add(f["report_id"])
                elif answer == "stop_reporting" and st["stopped"] is None:
                    st["stopped"] = st["client_id"]
            elif "resume_reporting" in step:
                st = copy(st)
                st["client_id"] = step["resume_reporting"]
                if st["stopped"] is not None and st["stopped"] != st["client_id"]:
                    for _, intent in st["pending"]:
                        st["dropped"][intent["report_id"]] = st["stopped"]
                    st["pending"] = []
                st["stopped"] = None
            elif "expect_refused" in step:
                checked += 1
                if step["expect_refused"] != sorted(st["refused"]):
                    wrong.append(f"{at}: refused {step['expect_refused']}, derived {sorted(st['refused'])}")
            elif "expect_dropped" in step:
                checked += 1
                if step["expect_dropped"] != sorted(st["dropped"]):
                    wrong.append(f"{at}: dropped {step['expect_dropped']}, derived {sorted(st['dropped'])}")
            elif "expect_stopped" in step:
                checked += 1
                if step["expect_stopped"] != (st["stopped"] or False):
                    wrong.append(f"{at}: stopped {step['expect_stopped']}, derived {st['stopped']}")

    run(fresh(), setup["station_now_ms"], data["steps"], "")
    case.check(
        not wrong,
        f"{made_count} reports made, each exactly at the step and in the order derived (a final after the deadline from the own revoke's revoked_at_ms or issued_at, clamped and lowered by every learn, or at its last covered host; its not_before the reports of the hosts counted then; none from a learn or a tick); {checked} sends, starts, refusals, drops and stops, each the derived one",
        "; ".join(wrong),
    )


# ------------------------------------------------- r9-vectors-push-hint

# RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305
# (the suite of R9.9), written from the RFC with the `cryptography` package's
# primitives: no code of this repository.
_KEM_SUITE = b"KEM" + (0x0020).to_bytes(2, "big")
_SUITE = b"HPKE" + (0x0020).to_bytes(2, "big") + (0x0001).to_bytes(2, "big") + (0x0003).to_bytes(2, "big")


def _labeled_extract(salt, label, ikm, suite):
    return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()


def _labeled_expand(prk, label, info, length, suite):
    labeled = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=labeled).derive(prk)


def hpke_derive_key_pair(ikm):
    """DeriveKeyPair for X25519: (secret, public)."""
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
    """Single-shot seal with the ephemeral DeriveKeyPair(ikm_e): (enc, ct)."""
    secret_e, enc_key = hpke_derive_key_pair(ikm_e)
    dh = x25519.X25519PrivateKey.from_private_bytes(secret_e).exchange(
        x25519.X25519PublicKey.from_public_bytes(recipient_public)
    )
    key, nonce = _hpke_schedule(dh, enc_key, recipient_public, info)
    return enc_key, ChaCha20Poly1305(key).encrypt(nonce, plaintext, b"")


def hpke_open(secret, enc_key, ct, info):
    """Single-shot open; raises InvalidTag when it doesn't open."""
    recipient_public = x25519_public(secret)
    dh = x25519.X25519PrivateKey.from_private_bytes(secret).exchange(
        x25519.X25519PublicKey.from_public_bytes(enc_key)
    )
    key, nonce = _hpke_schedule(dh, enc_key, recipient_public, info)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, b"")


PUSH_KEY_FIELDS = ("account_id", "genesis_hash", "host_id", "host_trust_gen")


def push_seal_info(body):
    """The seal `info` (R9.9) of an approval hint."""
    return enc([
        "atem-push-seal-v1",
        body["account_id"],
        unhex(body["genesis_hash"]),
        body["host_id"],
        u64(body["host_trust_gen"]),
        body["approval_id"],
        body["session_id"],
        body["process_gen"],
        u64(body["created_at"]),
        u64(body["expires_at"]),
        body["recipient"]["device_id"],
        body["recipient"]["enc_kid"],
    ])


UUID_V4 = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"


# Unicode's White_Space property (PropList.txt, Unicode 18.0.0), as
# inclusive code point ranges, written out from the core's generated table
# (`crates/atem-client/src/session/framing/unicode_data.rs`'s WHITE_SPACE,
# made by `scripts/gen-framing-unicode.py`) so this checker doesn't depend on
# Python's own Unicode data: `str.isspace()` is another set (it adds U+001C
# to U+001F). `cargo test -p atem-client --test vectors
# checker_white_space_is_the_framing_modules` holds them equal. A
# task's text (host-work-v1 §4) and a Station's (session-v1 R9.7b) must
# each carry something else.
WHITE_SPACE_RANGES = [
    (0x0009, 0x000D), (0x0020, 0x0020), (0x0085, 0x0085), (0x00A0, 0x00A0),
    (0x1680, 0x1680), (0x2000, 0x200A), (0x2028, 0x2029), (0x202F, 0x202F),
    (0x205F, 0x205F), (0x3000, 0x3000),
]
WHITE_SPACE = {chr(c) for a, b in WHITE_SPACE_RANGES for c in range(a, b + 1)}


# General_Category Cf (format characters) of Unicode 18.0.0, as inclusive
# code point ranges: the set the Rust core's `framing::is_format` gives
# (unicode-properties 0.1.5), written out so this checker doesn't depend
# on Python's own Unicode version. `cargo test -p atem-client --test vectors
# checker_format_ranges_are_the_framing_modules` holds them equal.
CF_RANGES = [
    (0x00AD, 0x00AD), (0x0600, 0x0605), (0x061C, 0x061C), (0x06DD, 0x06DD),
    (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2), (0x180E, 0x180E),
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F),
    (0xFEFF, 0xFEFF), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD), (0x110CD, 0x110CD),
    (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
]


def is_control(c):
    """General_Category Cc (stable since Unicode 1.1): U+0000-001F, U+007F-009F."""
    return ord(c) <= 0x1F or 0x7F <= ord(c) <= 0x9F


def is_format(c):
    """General_Category Cf of Unicode 18.0.0 (CF_RANGES)."""
    return any(a <= ord(c) <= b for a, b in CF_RANGES)


def check_push_hint(file, data, report, context):
    """Push hints (R9.9): every hint's body jcs and signing input, the host's
    signature (by the key the chain names for it), `sealed_hash`, `enc_kid`,
    the seal `info` from the body's fields, the sealed part opened with RFC
    9180 written here and sealed again from the ephemeral to the same `enc`
    and `ct`; the resolved hint's and the seens' signatures. Verdicts and
    refusals are the Rust runner's and the binding suites' (R9.12)."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
    replay = Replay([entries[label] for label in LOG_L])
    host_alg, host_public = test_key_of(keys, "host-a")
    named = replay.hosts[("host-a", max(g for (h, g) in replay.hosts if h == "host-a"))]
    with report.case(file, "host key") as case:
        case.equal((named["alg"], b64u_decode(named["pub"])), (host_alg, host_public), "host-a's host_key in log L")
        case.equal(data["verifier_now"] > 0, True, "verifier_now")

    secrets = data["recipient_secrets"]
    with report.case(file, "recipient secrets") as case:
        for device, secret in secrets.items():
            case.equal(x25519_public(unhex(secret)), keys.public(device, "enc"), f"{device}'s enc key")

    def check_hint(name, wire, details=None, sealed_expected=True):
        with report.case(file, name) as case:
            case.equal(sorted(wire), ["body", "ct", "enc", "sig"] if "enc" in wire else ["body", "sig"], "wire keys")
            body = wire["body"]
            text = jcs(body)
            case.check(len(text.encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            case.equal(body["type"], "atem-push-hint", "type")
            signing_input = enc(["atem-push-hint-v1", text])
            if details is not None:
                case.equal(signing_input.hex(), details["signing_input_hex"], "signing input")
            case.check(verify(host_alg, host_public, b64u_decode(wire["sig"]), signing_input), "host signature")
            if "enc" not in wire:
                return
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            hash_ok = sha256(enc([enc_bytes, ct])).hex() == body["sealed_hash"]
            if sealed_expected:
                case.check(hash_ok, "sealed_hash = SHA-256(enc([enc, ct]))")
            else:
                case.check(not hash_ok, "sealed_hash names another sealed part")
            device = body["recipient"]["device_id"]
            # (A refused case spells it in upper case: the same 8 bytes.)
            case.equal(enc_kid(keys.public(device, "enc")), body["recipient"]["enc_kid"].lower(), f"{device}'s enc_kid")
            if details is None or not sealed_expected:
                return
            info = push_seal_info(body)
            case.equal(info.hex(), details["info_hex"], "seal info from the body's fields")
            case.equal(sha256(enc([enc_bytes, ct])).hex(), details["sealed_hash"], "sealed_hash")
            case.equal((enc_bytes.hex(), ct.hex()), (details["enc_hex"], details["ct_hex"]), "enc and ct")
            plain = hpke_open(unhex(secrets[device]), enc_bytes, ct, info)
            case.equal(plain.decode(), details["plain_jcs"], f"opens for {device} (RFC 9180, ChaCha20-Poly1305)")
            case.equal(jcs(json.loads(plain, object_pairs_hook=_no_duplicates)), plain.decode(), "the plaintext is canonical")
            other = "dev-mac" if device == "dev-phone" else "dev-phone"
            try:
                hpke_open(unhex(secrets[other]), enc_bytes, ct, info)
                case.fail(f"{other} opened it")
            except Exception:
                case.check(True, f"{other} can't open it")
            resealed = hpke_seal(keys.public(device, "enc"), info, plain, unhex(details["ikmE_hex"]))
            case.equal(resealed, (enc_bytes, ct), "sealed again from ikmE: the same enc and ct")
            if "ikm_label" in details:
                case.equal(sha256(enc(["atem-r9-test-ikm", details["ikm_label"]])).hex(), details["ikmE_hex"], "ikmE from its label")

    for i, (wire, details) in enumerate(zip(data["open"], data["open_details"])):
        check_hint(f"open[{i}]", wire, details)
    for name in ("open_g75", "open_g75001"):
        check_hint(name, data[name], data[f"{name}_details"])
    for i, case_ in enumerate(data["invalid"]):
        # They carry open[0]'s sealed envelope: the same sealed_hash, as the
        # Rust runner's reasons assume.
        check_hint(f"invalid[{i}]", case_["hint"])
    check_hint("resolved", data["resolved"])
    for name, input_hex in (("seen", data["seen_signing_input_hex"]), ("seen_other_process_gen", data["seen_other_process_gen_details"]["signing_input_hex"])):
        with report.case(file, name) as case:
            wire = data[name]
            signing_input = enc(["atem-seen-v1", jcs(wire["body"])])
            case.equal(signing_input.hex(), input_hex, "signing input")
            case.check(verify(host_alg, host_public, b64u_decode(wire["sig"]), signing_input), "host signature")

    check_unlock_requested(file, data, report, context)
    check_task_status(file, data, report, context)
    check_episodes(file, data, report, context, KEY_NEEDED, "key", key_need_ok)
    check_episodes(file, data, report, context, CRED_REQUESTED, "cred", cred_request_ok)
    check_astation_message(file, data, report, context)


# The unlock_requested hints and the host.unlock ops (unlock custody,
# e2e-encryption.md "Unlock custody (#234)", agreed with Astation, #120
# 7727695614; the ack, the ops' wire and a retry's resolutions, #234
# 7777373284), read here from the contract: the hint's fields, the host's
# signature and binding against log L, its window (after created_at, by at
# most 300 s), each verifier's skew rule, staleness, the book (a resolved
# dominates its opens; the same identity with other bytes a duplicate),
# its sealed part; each op's reader; an answer's digest.
UNLOCK_KIND = "unlock_requested"
UNLOCK_TTL_MS = 300_000
UNLOCK_BASE_KEYS = {
    "type", "v", "kind", "account_id", "genesis_hash", "host_id", "host_trust_gen",
    "unlock_id", "created_at", "expires_at", "state",
}
UNLOCK_REASONS = ("granted", "denied", "expired")
UNLOCK_DENIED_CODES = (
    "not_a_custodian", "bad_request", "no_custody", "storage_kid_not_current", "time",
    "copy_too_old", "owner_denied",
)
UNLOCK_OUTCOMES = ("accepted", "recorded", "refused", "ended")
UNLOCK_ERRORS = ("forbidden", "stale_target", "invalid_request", "unsupported_version")
UNLOCK_REFUSALS = ("malformed", "binding", "bad_signature", "invalid_times", "skew", "stale", "bad_sealed", "duplicate")
SAFE_MAX = 2**53 - 1


def _unlock_nat(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= SAFE_MAX


class UnlockBook:
    """Accepted unlock hints by identity, and the resolved unlocks (a
    resolved dominates its opens)."""

    def __init__(self):
        self.held, self.resolved = {}, set()


def unlock_identity(body):
    """(account, genesis, host, generation, unlock_id, state, device or None)."""
    device = body["recipient"]["device_id"] if body["state"] == "open" else None
    return (body["account_id"], body["genesis_hash"], body["host_id"], body["host_trust_gen"], body["unlock_id"], body["state"], device)


def unlock_hint_verdict(wire, now, verifier, log, book):
    """What `verifier` ("client" or "relay") makes of an unlock hint at
    `now`, after the hints in `book`: a refusal's code, or what the book
    does with it (accepted, idempotent, ignored_after_resolved). `log` is
    (account, genesis hex, {host_id: (newest generation, alg, public)})."""
    account, genesis, hosts = log
    body = wire.get("body")
    if not isinstance(body, dict) or body.get("type") != "atem-push-hint" or body.get("kind") != UNLOCK_KIND:
        return "malformed"
    state = body.get("state")
    own = {"open": {"recipient", "sealed_hash"}, "resolved": {"reason", "resolved_at"}}.get(state)
    if own is None or set(body) != UNLOCK_BASE_KEYS | own:
        return "malformed"
    if not (
        isinstance(body["account_id"], str) and body["account_id"]
        and isinstance(body["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["genesis_hash"])
        and isinstance(body["host_id"], str) and body["host_id"]
        and _unlock_nat(body["host_trust_gen"]) and body["host_trust_gen"] >= 1
        and isinstance(body["unlock_id"], str) and re.fullmatch(UUID_V4, body["unlock_id"])
        and _unlock_nat(body["created_at"]) and _unlock_nat(body["expires_at"])
    ):
        return "malformed"
    if state == "open":
        r = body["recipient"]
        if not (
            isinstance(r, dict) and sorted(r) == ["device_id", "enc_kid"] and isinstance(r["device_id"], str)
            and isinstance(r["enc_kid"], str) and re.fullmatch(r"[0-9a-f]{16}", r["enc_kid"])
            and isinstance(body["sealed_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["sealed_hash"])
        ):
            return "malformed"
    elif body["reason"] not in UNLOCK_REASONS or not _unlock_nat(body["resolved_at"]):
        return "malformed"
    # The host's newest key signs it; then the binding to the verifier's log.
    if body["host_id"] not in hosts:
        return "binding"
    gen, alg, public = hosts[body["host_id"]]
    if not verify(alg, public, b64u_decode(wire["sig"]), enc(["atem-push-hint-v1", jcs(body)])):
        return "bad_signature"
    if body["account_id"] != account or body["genesis_hash"] != genesis or body["host_trust_gen"] != gen:
        return "binding"
    created, expires = body["created_at"], body["expires_at"]
    if not (expires > created and expires - created <= UNLOCK_TTL_MS):
        return "invalid_times"
    if verifier == "client" and created > now + 300_000:
        return "skew"
    if verifier == "relay" and state == "open" and abs(created - now) > 120_000:
        return "skew"
    if expires + 300_000 <= now:
        return "stale"
    identity = unlock_identity(body)
    if state == "open" and identity[:5] in book.resolved:
        return "ignored_after_resolved"
    if identity in book.held:
        return "idempotent" if book.held[identity] == wire else "duplicate"
    sealed = "enc" in wire and "ct" in wire
    if state == "open":
        if not sealed or sha256(enc([b64u_decode(wire["enc"]), b64u_decode(wire["ct"])])).hex() != body["sealed_hash"]:
            return "bad_sealed"
    elif "enc" in wire or "ct" in wire:
        return "bad_sealed"
    book.held[identity] = wire
    if state == "resolved":
        book.resolved.add(identity[:5])
    return "accepted"


def relay_receive_unlock(wire, now, log, book):
    """The relay's verdict on a received unlock hint: bytes it holds are
    idempotent whenever they come (or ignored, an open of a resolved
    unlock), before any check; else the relay's verification and its book."""
    for identity, held in book.held.items():
        if held == wire:
            return "ignored_after_resolved" if identity[5] == "open" and identity[:5] in book.resolved else "idempotent"
    return unlock_hint_verdict(wire, now, "relay", log, book)


def std_b64(text, max_len):
    """Standard base64 with canonical padding and bits, at most `max_len`
    bytes decoded (refused by its length before it is decoded)."""
    if not isinstance(text, str) or len(text) > -(-max_len // 3) * 4 or re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", text) is None:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return None
    if base64.b64encode(raw).decode() != text or len(raw) > max_len:
        return None
    return raw


def unlock_data(message, op, keys):
    """A session message's data with v 1, this op and exactly `keys`."""
    if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
        return None
    d = message["data"]
    if not isinstance(d, dict) or set(d) != {"v", "op"} | set(keys):
        return None
    if not (isinstance(d["v"], int) and not isinstance(d["v"], bool) and d["v"] == 1) or d["op"] != op:
        return None
    return d


def _uuid4(v):
    return isinstance(v, str) and re.fullmatch(UUID_V4, v) is not None


def unlock_grant_ok(g):
    """Today's unlockGrant shape: exactly {grant: {statement, signature},
    encapped_key, ciphertext}, each standard base64 of at most 1 KiB."""
    if not isinstance(g, dict) or sorted(g) != ["ciphertext", "encapped_key", "grant"]:
        return False
    inner = g["grant"]
    if not isinstance(inner, dict) or sorted(inner) != ["signature", "statement"]:
        return False
    return all(std_b64(t, 1024) is not None for t in (inner["statement"], inner["signature"], g["encapped_key"], g["ciphertext"]))


def unlock_denied_ok(d):
    """denied{code, reason, revoked?, held?}: a known code, the reason as
    service text, revoked a boolean, held exactly {storage_kid, epoch}."""
    if not isinstance(d, dict) or not {"code", "reason"} <= set(d) <= {"code", "reason", "revoked", "held"}:
        return False
    if d["code"] not in UNLOCK_DENIED_CODES or not service_text_ok(d["reason"]):
        return False
    if "revoked" in d and not isinstance(d["revoked"], bool):
        return False
    if "held" in d:
        h = d["held"]
        if not (
            isinstance(h, dict) and sorted(h) == ["epoch", "storage_kid"]
            and isinstance(h["storage_kid"], str) and re.fullmatch(r"[0-9a-f]{8}", h["storage_kid"])
            and _unlock_nat(h["epoch"]) and h["epoch"] >= 1
        ):
            return False
    return True


def unlock_ask_ok(ask):
    """An unlock's ask {by, session_id?, machine?}
    (designs/credentials.md "Unlock"): session_id exactly with `session`,
    machine {kind, sig} of 64 bytes in standard base64 or
    {kind: "fingerprint", value} of 64 lowercase hex."""
    if not isinstance(ask, dict) or not set(ask) <= {"by", "session_id", "machine"}:
        return False
    if ask.get("by") not in ("auto", "person", "session") or ("session_id" in ask) != (ask["by"] == "session"):
        return False
    if "session_id" in ask and not (isinstance(ask["session_id"], str) and re.fullmatch(ENTRY_SESSION, ask["session_id"])):
        return False
    if "machine" in ask:
        m = ask["machine"]
        if not isinstance(m, dict):
            return False
        if m.get("kind") in ("secure_enclave", "tpm2"):
            return set(m) == {"kind", "sig"} and len(std_b64(m["sig"], 64) or b"") == 64
        return m.get("kind") == "fingerprint" and set(m) == {"kind", "value"} and isinstance(m["value"], str) and re.fullmatch(r"[0-9a-f]{64}", m["value"]) is not None
    return True


def unlock_op_ok(op, message):
    """Whether the reader of `op` takes `message`."""
    if op == "unlock_get":
        d = unlock_data(message, op, ["id", "unlock_id"])
        return d is not None and _uuid4(d["id"]) and _uuid4(d["unlock_id"])
    if op == "unlock_pending":
        d = unlock_data(message, op, ["id", "re", "unlock_id", "request", "signature", "ask"])
        if d is None or not all(_uuid4(d[k]) for k in ("id", "re", "unlock_id")) or not unlock_ask_ok(d["ask"]):
            return False
        request, signature = std_b64(d["request"], 1024), std_b64(d["signature"], 64)
        return request is not None and len(request) >= 1 and signature is not None and len(signature) == 64
    if op == "unlock_answer":
        for field, rule in (("grant", unlock_grant_ok), ("denied", unlock_denied_ok)):
            d = unlock_data(message, op, ["id", "unlock_id", field])
            if d is not None:
                return _uuid4(d["id"]) and _uuid4(d["unlock_id"]) and rule(d[field])
        return False
    if op == "unlock_result":
        d = unlock_data(message, op, ["id", "re", "unlock_id", "outcome"])
        return d is not None and all(_uuid4(d[k]) for k in ("id", "re", "unlock_id")) and d["outcome"] in UNLOCK_OUTCOMES
    raise ValueError(op)


def unlock_answer_digest(message):
    """SHA-256 of jcs({unlock_id, grant | denied}): the answer a resend
    repeats (everything but the message's id)."""
    d = message["data"]
    field = "grant" if "grant" in d else "denied"
    return sha256(jcs({"unlock_id": d["unlock_id"], field: d[field]}).encode()).hex()


APPROVAL_HINT_KEYS = {
    "type", "v", "state", "account_id", "genesis_hash", "host_id", "host_trust_gen",
    "session_id", "process_gen", "approval_id", "created_at", "expires_at",
}


def approval_hint_shaped(body):
    """An approval hint's exact fields (R9.9): no `kind`, its state's own."""
    own = {"open": {"recipient", "sealed_hash"}, "resolved": {"reason", "resolved_at"}}.get(body.get("state"))
    return own is not None and set(body) == APPROVAL_HINT_KEYS | own


def unlock_ack_ok(a):
    """An unlock hint's push_ack entry, exactly: `kind`, the five identity
    fields read as a hint's, `state`, and `device_id` (a string) on an open
    only (R38)."""
    if not isinstance(a, dict) or a.get("kind") != UNLOCK_KIND:
        return False
    keys = {"kind", "account_id", "genesis_hash", "host_id", "host_trust_gen", "unlock_id", "state"}
    if a.get("state") == "open":
        keys = keys | {"device_id"}
    elif a.get("state") != "resolved":
        return False
    if set(a) != keys:
        return False
    return (
        isinstance(a["account_id"], str) and a["account_id"] != ""
        and isinstance(a["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", a["genesis_hash"]) is not None
        and isinstance(a["host_id"], str) and a["host_id"] != ""
        and _unlock_nat(a["host_trust_gen"]) and a["host_trust_gen"] >= 1
        and _uuid4(a["unlock_id"])
        and (a["state"] != "open" or isinstance(a["device_id"], str))
    )


# The task_status hints (designs/offline-tasks.md §4.4, feature
# host.task_hints; agreed in principle with Astation, #120 7689760742 item
# 11; the identity with created_at, the ack and a later hint dominating an
# earlier one are Atem's readings, for Astation's agreement), read here from
# the contract: the hint's fields, the host's signature and binding against
# log L, its window (after created_at, by at most 900 s), each verifier's
# skew rule, staleness, the book (a task's later hint dominates its earlier
# one; the same identity with other bytes a duplicate), its sealed part and
# the sealed facts.
TASK_KIND = "task_status"
TASK_HINT_KEYS = {
    "type", "v", "kind", "account_id", "genesis_hash", "host_id", "host_trust_gen",
    "hint_id", "created_at", "expires_at", "recipient", "sealed_hash",
}
TASK_REFUSALS = ("malformed", "binding", "bad_signature", "invalid_times", "skew", "stale", "bad_sealed", "duplicate")


class TaskBook:
    """Accepted task hints by identity, and the latest created_at accepted
    per task and device (a later hint dominates an earlier one)."""

    def __init__(self):
        self.held, self.latest = {}, {}


def task_identity(body):
    """(account, genesis, host, generation, hint_id, created_at, device)."""
    return (
        body["account_id"], body["genesis_hash"], body["host_id"], body["host_trust_gen"],
        body["hint_id"], body["created_at"], body["recipient"]["device_id"],
    )


def task_of(identity):
    """A hint identity's task and device (its created_at left out)."""
    return identity[:5] + identity[6:]


def task_hint_verdict(wire, now, verifier, log, book):
    """What `verifier` ("client" or "relay") makes of a task hint at `now`,
    after the hints in `book`: a refusal's code, or what the book does with
    it (accepted, idempotent, ignored_after_resolved). `log` is (account,
    genesis hex, {host_id: (newest generation, alg, public)})."""
    account, genesis, hosts = log
    body = wire.get("body")
    if not isinstance(body, dict) or body.get("type") != "atem-push-hint" or body.get("kind") != TASK_KIND:
        return "malformed"
    if set(body) != TASK_HINT_KEYS:
        return "malformed"
    r = body["recipient"]
    if not (
        isinstance(body["account_id"], str) and body["account_id"]
        and isinstance(body["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["genesis_hash"])
        and isinstance(body["host_id"], str) and body["host_id"]
        and _unlock_nat(body["host_trust_gen"]) and body["host_trust_gen"] >= 1
        and isinstance(body["hint_id"], str) and re.fullmatch(UUID_V4, body["hint_id"])
        and _unlock_nat(body["created_at"]) and _unlock_nat(body["expires_at"])
        and isinstance(r, dict) and sorted(r) == ["device_id", "enc_kid"] and isinstance(r["device_id"], str)
        and isinstance(r["enc_kid"], str) and re.fullmatch(r"[0-9a-f]{16}", r["enc_kid"])
        and isinstance(body["sealed_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["sealed_hash"])
    ):
        return "malformed"
    # The host's newest key signs it; then the binding to the verifier's log.
    if body["host_id"] not in hosts:
        return "binding"
    gen, alg, public = hosts[body["host_id"]]
    if not verify(alg, public, b64u_decode(wire["sig"]), enc(["atem-push-hint-v1", jcs(body)])):
        return "bad_signature"
    if body["account_id"] != account or body["genesis_hash"] != genesis or body["host_trust_gen"] != gen:
        return "binding"
    created, expires = body["created_at"], body["expires_at"]
    if not (expires > created and expires - created <= 900_000):
        return "invalid_times"
    if verifier == "client" and created > now + 300_000:
        return "skew"
    if verifier == "relay" and abs(created - now) > 120_000:
        return "skew"
    if expires + 300_000 <= now:
        return "stale"
    identity = task_identity(body)
    if book.latest.get(task_of(identity), -1) > created:
        return "ignored_after_resolved"
    if identity in book.held:
        return "idempotent" if book.held[identity] == wire else "duplicate"
    if "enc" not in wire or "ct" not in wire or sha256(enc([b64u_decode(wire["enc"]), b64u_decode(wire["ct"])])).hex() != body["sealed_hash"]:
        return "bad_sealed"
    book.held[identity] = wire
    book.latest[task_of(identity)] = created
    return "accepted"


def relay_receive_task(wire, now, log, book):
    """The relay's verdict on a received task hint: bytes it holds are
    idempotent whenever they come (or ignored, an earlier hint of a task
    whose later one it holds), before any check; else the relay's
    verification and its book."""
    for identity, held in book.held.items():
        if held == wire:
            return "ignored_after_resolved" if book.latest.get(task_of(identity), -1) > identity[5] else "idempotent"
    return task_hint_verdict(wire, now, "relay", log, book)


def task_facts_ok(facts):
    """A task hint's sealed facts: exactly {detail, state, task_id}, a UUID
    v4 task, `state` a status a task can have and a receipt may carry, and
    `detail` its reason, empty for none: Paused and Cancelled have one
    (designs/messages-and-tasks.md §6, §7)."""
    return (
        isinstance(facts, dict) and sorted(facts) == ["detail", "state", "task_id"]
        and all(isinstance(facts[k], str) for k in facts)
        and re.fullmatch(UUID_V4, facts["task_id"]) is not None
        and facts["state"] in ITEM_STATUS
        and ITEM_STATUS[facts["state"]]["task"] and ITEM_STATUS[facts["state"]]["receipt"]
        and (
            facts["state"] not in ("paused", "cancelled")
            if facts["detail"] == ""
            else item_reason(facts["state"], facts["detail"]) is not None
        )
    )


def task_ack_ok(a):
    """A task hint's push_ack entry, exactly: `kind`, the five identity
    fields read as a hint's, the hint's `created_at` and `device_id`."""
    keys = {"kind", "account_id", "genesis_hash", "host_id", "host_trust_gen", "hint_id", "created_at", "device_id"}
    if not isinstance(a, dict) or a.get("kind") != TASK_KIND or set(a) != keys:
        return False
    return (
        isinstance(a["account_id"], str) and a["account_id"] != ""
        and isinstance(a["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", a["genesis_hash"]) is not None
        and isinstance(a["host_id"], str) and a["host_id"] != ""
        and _unlock_nat(a["host_trust_gen"]) and a["host_trust_gen"] >= 1
        and _uuid4(a["hint_id"])
        and _unlock_nat(a["created_at"])
        and isinstance(a["device_id"], str)
    )


def check_task_status(file, data, report, context):
    """r9-vectors-push-hint's task entries: every hint's signing input and
    host signature, enc_kid, seal info from its fields, its sealed part
    opened here and sealed again from ikmE, the facts exactly {detail,
    state, task_id} and within their rules; each hint's ack entry; every
    verdict of the refused cases and sequences derived here; the refused
    facts; each kind's verifier refusing the others; the acks that don't
    read."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
    replay = Replay([entries[label] for label in LOG_L])
    gens = [g for (h, g) in replay.hosts if h == "host-a"]
    host_key = replay.hosts[("host-a", max(gens))]
    log = (mlog["account_id"], mlog["genesis_hash"], {"host-a": (max(gens), host_key["alg"], b64u_decode(host_key["pub"]))})
    secrets = data["recipient_secrets"]
    now = data["verifier_now"]

    hints = data["task_status"]
    details = data["task_status_details"]
    acks = data["task_status_acks"]
    with report.case(file, "task_status: shape") as case:
        case.equal((len(hints), len(details), len(acks)), (3, 3, 3), "three hints, each with its details and ack")
        b = [h["body"] for h in hints]
        case.equal((b[0]["hint_id"], b[0]["recipient"]["device_id"]), (b[1]["hint_id"], b[1]["recipient"]["device_id"]), "hints 0 and 1: one task, one sender")
        case.check(b[1]["created_at"] > b[0]["created_at"], "its end after its start")
        case.check(b[2]["hint_id"] != b[0]["hint_id"], "hint 2: another task")
        case.check(all(x["expires_at"] - x["created_at"] == 900_000 for x in b), "a window of exactly 900000 ms")
        case.equal([d["facts"]["state"] for d in details], ["delivered", "completed", "cancelled"], "Delivered, then Completed; a task Cancelled")
        longest = [f"ses-aaaaaaaaaaa{c}" for c in "abcdefghijklmnopqrst"]
        case.equal(details[2]["facts"]["detail"], several_agents_match_text(longest), "the longest reason a host writes")
    for i, (wire, d, ack) in enumerate(zip(hints, details, acks)):
        name = f"task_status[{i}]"
        with report.case(file, name) as case:
            body = wire["body"]
            signing_input = enc(["atem-push-hint-v1", jcs(body)])
            case.equal(signing_input.hex(), d["signing_input_hex"], "signing input")
            case.check(len(jcs(body).encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            for verifier in ("client", "relay"):
                case.equal(task_hint_verdict(wire, now, verifier, log, TaskBook()), "accepted", f"taken by a {verifier} at verifier_now")
            case.check(not any(k in body for k in ("task_id", "state", "detail", "approval_id", "unlock_id")), "no sealed fact or other kind's id in the clear")
            want = {"kind": TASK_KIND, "created_at": body["created_at"], "device_id": body["recipient"]["device_id"]}
            want.update({k: body[k] for k in PUSH_KEY_FIELDS + ("hint_id",)})
            case.equal(ack, want, "ack entry")
            case.check(task_ack_ok(ack), "the ack reads")
            device = body["recipient"]["device_id"]
            case.equal(device, d["device_id"], "the recipient")
            case.equal(enc_kid(keys.public(device, "enc")), body["recipient"]["enc_kid"], f"{device}'s enc_kid")
            info = enc([
                "atem-push-seal-v1", body["account_id"], unhex(body["genesis_hash"]), body["host_id"],
                u64(body["host_trust_gen"]), TASK_KIND, body["hint_id"], u64(body["created_at"]),
                u64(body["expires_at"]), device, body["recipient"]["enc_kid"],
            ])
            case.equal(info.hex(), d["info_hex"], "seal info from the body's fields (11 fields)")
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            case.equal((enc_bytes.hex(), ct.hex()), (d["enc_hex"], d["ct_hex"]), "enc and ct")
            case.equal(sha256(enc([enc_bytes, ct])).hex(), body["sealed_hash"], "sealed_hash = SHA-256(enc([enc, ct]))")
            plain = hpke_open(unhex(secrets[device]), enc_bytes, ct, info)
            case.equal(plain.decode(), d["plain_jcs"], f"opens for {device}")
            parsed = json.loads(plain, object_pairs_hook=_no_duplicates)
            case.equal(parsed, d["facts"], "the facts")
            case.equal(jcs(parsed), plain.decode(), "the plaintext is canonical")
            case.check(task_facts_ok(parsed), "exactly {detail, state, task_id}, within their rules")
            other = "dev-mac" if device == "dev-phone" else "dev-phone"
            try:
                hpke_open(unhex(secrets[other]), enc_bytes, ct, info)
                case.fail(f"{other} opened it")
            except Exception:
                case.check(True, f"{other} can't open it")
            case.equal(sha256(enc(["atem-r9-test-ikm", d["ikm_label"]])).hex(), d["ikmE_hex"], "ikmE from its label")
            case.equal(hpke_seal(keys.public(device, "enc"), info, plain, unhex(d["ikmE_hex"])), (enc_bytes, ct), "sealed again from ikmE: the same enc and ct")

    invalid = data["task_status_invalid"]
    seen = set()
    for c in invalid:
        with report.case(file, f"task_status_invalid {c['name']}") as case:
            for verifier in ("client", "relay"):
                book = TaskBook()
                for i in c["book"]:
                    case.equal(task_hint_verdict(hints[i], c["now"], verifier, log, book), "accepted", f"book: task_status[{i}]")
                got = task_hint_verdict(c["hint"], c["now"], verifier, log, book)
                case.equal(got, c[verifier], f"{verifier}: {c['reason']}")
                seen.add(got)
            if "enc" in c["hint"] and c["client"] not in ("bad_sealed", "duplicate") and c["name"] != "another_device_apart":
                case.check(c["hint"]["enc"] == hints[0]["enc"] and c["hint"]["ct"] == hints[0]["ct"], "task_status[0]'s envelope")
    with report.case(file, "task_status_invalid: coverage") as case:
        case.check(set(TASK_REFUSALS) <= seen, "every refusal", f"missing {sorted(set(TASK_REFUSALS) - seen)}")
        case.check("ignored_after_resolved" in seen, "an earlier hint after a later one")
        case.check(any(c["client"] != c["relay"] for c in invalid), "a case the two verifiers judge apart")

    for c in data["task_status_invalid_facts"]:
        with report.case(file, f"task_status_invalid_facts {c['name']}") as case:
            wire = c["hint"]
            body = wire["body"]
            for verifier in ("client", "relay"):
                case.equal(task_hint_verdict(wire, now, verifier, log, TaskBook()), "accepted", f"taken by a {verifier}")
            case.equal(c["code"], "malformed", "refused at open as malformed")
            device = c["device_id"]
            case.equal(body["recipient"]["device_id"], device, "the recipient")
            info = enc([
                "atem-push-seal-v1", body["account_id"], unhex(body["genesis_hash"]), body["host_id"],
                u64(body["host_trust_gen"]), TASK_KIND, body["hint_id"], u64(body["created_at"]),
                u64(body["expires_at"]), device, body["recipient"]["enc_kid"],
            ])
            case.equal(info.hex(), c["info_hex"], "seal info from the body's fields")
            plain = hpke_open(unhex(secrets[device]), b64u_decode(wire["enc"]), b64u_decode(wire["ct"]), info)
            case.equal(plain.decode(), jcs(c["facts"]), "opens to exactly the stated facts")
            case.check(not task_facts_ok(c["facts"]), "facts a sender refuses")
    with report.case(file, "task_status_invalid_facts: coverage") as case:
        facts = [c["facts"] for c in data["task_status_invalid_facts"]]
        case.check(any(f.get("state") == "sent" for f in facts), "a status the task's host never has")
        case.check(any(f.get("state") == "paused" and f.get("detail") == "" for f in facts), "Paused without its reason")
        case.check(any(len(c["facts"].get("detail", "").encode()) == 257 for c in data["task_status_invalid_facts"]), "a detail one byte over")

    for s in data["task_status_sequences"]:
        with report.case(file, f"task_status_sequences {s['name']}") as case:
            book = TaskBook()
            got = [relay_receive_task(hints[i], now, log, book) for i in s["hints"]]
            case.equal(got, s["verdicts"], "the relay's verdicts in order")

    for c in data["task_status_cross_kind"]:
        with report.case(file, f"task_status_cross_kind {c['name']}") as case:
            source = data[c["from"]]
            wire = source[c["index"]] if "index" in c else source
            body = wire["body"]
            own = {"task_status": "task", "open": "approval", "resolved": "approval", "unlock_requested": "unlock"}[c["from"]]
            case.check(own != c["verifier"], "another kind's verifier")
            for verifier in ("client", "relay"):
                if c["verifier"] == "task":
                    got = task_hint_verdict(wire, now, verifier, log, TaskBook())
                elif c["verifier"] == "unlock":
                    got = unlock_hint_verdict(wire, now, verifier, log, UnlockBook())
                else:
                    got = "accepted" if approval_hint_shaped(body) else "malformed"
                case.equal(got, c["code"], f"{c['verifier']} verifier ({verifier})")
    with report.case(file, "task_status_cross_kind: coverage") as case:
        pairs = {(c["from"] if c["from"] != "resolved" else "open", c["verifier"]) for c in data["task_status_cross_kind"]}
        case.check({("task_status", "approval"), ("task_status", "unlock"), ("open", "task"), ("unlock_requested", "task")} <= pairs, "every kind to every other kind's verifier")

    with report.case(file, "task_status_invalid_acks") as case:
        for c in data["task_status_invalid_acks"]:
            case.check(not task_ack_ok(c["ack"]), f"{c['name']}: refused")
        case.check(len(data["task_status_invalid_acks"]) >= 11, "eleven refused forms")


def check_unlock_requested(file, data, report, context):
    """r9-vectors-push-hint's unlock entries: every hint's signing input and
    host signature, enc_kid, seal info from its fields, its sealed part
    opened here and sealed again from ikmE, the plaintext exactly
    {request_hash} naming custody-v1.json's request; each hint's ack entry;
    every verdict of the refused cases and sequences derived here; each op
    message's verdict by readers written here; the refusals' shape; each
    answer's digest."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
    replay = Replay([entries[label] for label in LOG_L])
    gens = [g for (h, g) in replay.hosts if h == "host-a"]
    host_key = replay.hosts[("host-a", max(gens))]
    log = (mlog["account_id"], mlog["genesis_hash"], {"host-a": (max(gens), host_key["alg"], b64u_decode(host_key["pub"]))})
    secrets = data["recipient_secrets"]
    now = data["verifier_now"]
    with open(context["fixtures"] / "custody" / "custody-v1.json", encoding="utf-8") as f:
        custody = json.load(f)
    requests = {r["name"]: r for r in custody["requests"]}
    grants = {g["name"]: g for g in custody["grants"]}
    unlock_auth = unhex(custody["inputs"]["keys"]["unlock_auth"]["pub"])
    request_of = {"U": "for-epoch-2", "R": "for-epoch-1", "L": "for-epoch-2"}

    hints = data["unlock_requested"]
    details = data["unlock_requested_details"]
    acks = data["unlock_requested_acks"]
    with report.case(file, "unlock_requested: shape") as case:
        case.equal((len(hints), len(details), len(acks)), (7, 7, 7), "seven hints, each with its details and ack")
        states = [h["body"]["state"] for h in hints]
        case.equal(states, ["open"] * 5 + ["resolved"] * 2, "five opens, then two resolved hints")
        by_unlock = {}
        for h in hints:
            by_unlock.setdefault(h["body"]["unlock_id"], set()).add(h["body"].get("recipient", {}).get("device_id"))
        case.equal(len(by_unlock), 3, "three unlocks: U, its retry R, and L")
    for i, (wire, d, ack) in enumerate(zip(hints, details, acks)):
        name = f"unlock_requested[{i}]"
        with report.case(file, name) as case:
            body = wire["body"]
            signing_input = enc(["atem-push-hint-v1", jcs(body)])
            case.equal(signing_input.hex(), d["signing_input_hex"], "signing input")
            case.check(len(jcs(body).encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            for verifier in ("client", "relay"):
                case.equal(unlock_hint_verdict(wire, now, verifier, log, UnlockBook()), "accepted", f"taken by a {verifier} at verifier_now")
            want = {"kind": UNLOCK_KIND, "state": body["state"]}
            want.update({k: body[k] for k in PUSH_KEY_FIELDS + ("unlock_id",)})
            if body["state"] == "open":
                want["device_id"] = body["recipient"]["device_id"]
            case.equal(ack, want, "ack entry (device_id on opens only)")
            case.check(unlock_ack_ok(ack), "the ack reads")
            if body["state"] == "resolved":
                case.check("enc" not in wire and "ct" not in wire, "no sealed part")
                continue
            device = body["recipient"]["device_id"]
            case.equal(device, d["device_id"], "the recipient")
            case.equal(enc_kid(keys.public(device, "enc")), body["recipient"]["enc_kid"], f"{device}'s enc_kid")
            info = enc([
                "atem-push-seal-v1", body["account_id"], unhex(body["genesis_hash"]), body["host_id"],
                u64(body["host_trust_gen"]), UNLOCK_KIND, body["unlock_id"], u64(body["created_at"]),
                u64(body["expires_at"]), device, body["recipient"]["enc_kid"],
            ])
            case.equal(info.hex(), d["info_hex"], "seal info from the body's fields (11 fields)")
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            case.equal((enc_bytes.hex(), ct.hex()), (d["enc_hex"], d["ct_hex"]), "enc and ct")
            case.equal(sha256(enc([enc_bytes, ct])).hex(), body["sealed_hash"], "sealed_hash = SHA-256(enc([enc, ct]))")
            plain = hpke_open(unhex(secrets[device]), enc_bytes, ct, info)
            case.equal(plain.decode(), d["plain_jcs"], f"opens for {device}")
            parsed = json.loads(plain, object_pairs_hook=_no_duplicates)
            case.check(sorted(parsed) == ["request_hash"] and re.fullmatch(r"[0-9a-f]{64}", parsed["request_hash"]) is not None, "exactly {request_hash}, 64 lowercase hex")
            case.equal(jcs(parsed), plain.decode(), "the plaintext is canonical")
            request = requests[request_of[d["unlock"]]]
            case.equal(parsed["request_hash"], sha256(unhex(request["statement"])).hex(), f"the hash of custody-v1.json's {request['name']}")
            other = "dev-mac" if device == "dev-phone" else "dev-phone"
            try:
                hpke_open(unhex(secrets[other]), enc_bytes, ct, info)
                case.fail(f"{other} opened it")
            except Exception:
                case.check(True, f"{other} can't open it")
            case.equal(sha256(enc(["atem-r9-test-ikm", d["ikm_label"]])).hex(), d["ikmE_hex"], "ikmE from its label")
            case.equal(hpke_seal(keys.public(device, "enc"), info, plain, unhex(d["ikmE_hex"])), (enc_bytes, ct), "sealed again from ikmE: the same enc and ct")

    with report.case(file, "unlock_requested: windows") as case:
        windows = {h["body"]["unlock_id"]: h["body"]["expires_at"] - h["body"]["created_at"] for h in hints[:5]}
        case.equal(sorted(windows.values()), [150_000, 300_000, 300_000], "U and R: 300 s; L, signed later: 150 s")
        for res in hints[5:]:
            opens = [h for h in hints[:5] if h["body"]["unlock_id"] == res["body"]["unlock_id"]]
            case.check(all((h["body"]["created_at"], h["body"]["expires_at"]) == (res["body"]["created_at"], res["body"]["expires_at"]) for h in opens), "a resolved hint carries its opens' window")
            case.equal(res["body"]["reason"], "granted", "the run ended by a grant")
        case.equal(hints[5]["body"]["resolved_at"], hints[6]["body"]["resolved_at"], "the run's end resolves both unlocks at once")

    invalid = data["unlock_requested_invalid"]
    seen = set()
    for c in invalid:
        with report.case(file, f"unlock_requested_invalid {c['name']}") as case:
            for verifier in ("client", "relay"):
                book = UnlockBook()
                for i in c["book"]:
                    case.equal(unlock_hint_verdict(hints[i], c["now"], verifier, log, book), "accepted", f"book: unlock_requested[{i}]")
                got = unlock_hint_verdict(c["hint"], c["now"], verifier, log, book)
                case.equal(got, c[verifier], f"{verifier}: {c['reason']}")
                seen.add(got)
            if "enc" in c["hint"] and c["client"] not in ("bad_sealed", "duplicate"):
                case.check(c["hint"]["enc"] == hints[1]["enc"] and c["hint"]["ct"] == hints[1]["ct"], "U's dev-phone envelope")
    with report.case(file, "unlock_requested_invalid: coverage") as case:
        case.check(set(UNLOCK_REFUSALS) <= seen, "every refusal", f"missing {sorted(set(UNLOCK_REFUSALS) - seen)}")
        case.check(any(c["client"] != c["relay"] for c in invalid), "a case the two verifiers judge apart")
        case.check(any(c["client"] == "accepted" and c["relay"] == "accepted" for c in invalid), "a resolved hint the relay's skew bound doesn't refuse")
        by_name = {c["name"]: c for c in invalid}

        def ahead(c):
            return c["hint"]["body"]["created_at"] - c["now"]

        bounds = {
            "created_at_the_relays_bound": (120_000, "accepted", "accepted"),
            "created_behind_the_relay": (-120_001, "accepted", "skew"),
            "created_ahead_of_the_relay": (120_001, "accepted", "skew"),
            "created_at_the_clients_bound": (300_000, "accepted", "skew"),
            "created_far_ahead": (300_001, "skew", "skew"),
        }
        for name, (offset, client, relay) in bounds.items():
            c = by_name.get(name)
            case.check(c is not None and ahead(c) == offset and (c["client"], c["relay"]) == (client, relay), f"{name}: {offset} ms from the clock, {client}/{relay}")
        stale = {name: by_name[name]["now"] - by_name[name]["hint"]["body"]["expires_at"] for name in ("stale", "stale_bound") if name in by_name}
        case.equal(stale, {"stale": 300_000, "stale_bound": 299_999}, "staleness at expires_at + 300000 and 1 ms before")

    for s in data["unlock_requested_sequences"]:
        with report.case(file, f"unlock_requested_sequences {s['name']}") as case:
            book = UnlockBook()
            got = [relay_receive_unlock(hints[i], now, log, book) for i in s["hints"]]
            case.equal(got, s["verdicts"], "the relay's verdicts in order")

    ops = data["unlock_ops"]
    for c in ops:
        with report.case(file, f"unlock_ops {c['name']}") as case:
            case.equal(unlock_op_ok(c["op"], c["message"]), c["valid"], f"{'read' if c['valid'] else 'refused'} by {c['op']}'s reader")
    with report.case(file, "unlock_ops: coverage and links") as case:
        both = {(c["op"], c["valid"]) for c in ops}
        case.equal(both, {(op, v) for op in ("unlock_get", "unlock_pending", "unlock_answer", "unlock_result") for v in (True, False)}, "every op read and refused")
        codes = {c["message"]["data"]["denied"]["code"] for c in ops if c["valid"] and c["op"] == "unlock_answer" and "denied" in c["message"]["data"]}
        case.equal(codes, set(UNLOCK_DENIED_CODES), "every denied.code read")
        outcomes = {c["message"]["data"]["outcome"] for c in ops if c["valid"] and c["op"] == "unlock_result"}
        case.equal(outcomes, set(UNLOCK_OUTCOMES), "every outcome read")
        reasons = sorted((len(c["message"]["data"]["denied"]["reason"].encode()), c["valid"]) for c in ops if c["name"].startswith("unlock_answer_reason_of_"))
        case.equal(reasons, [(256, True), (257, False)], "a reason at 256 bytes read, at 257 refused")
        pending = next(c for c in ops if c["name"] == "unlock_pending")["message"]["data"]
        statement, signature = base64.b64decode(pending["request"]), base64.b64decode(pending["signature"])
        case.equal(statement.hex(), requests["for-epoch-2"]["statement"], "the request is custody-v1.json's for-epoch-2")
        case.check(verify("ed25519", unlock_auth, signature, statement), "its signature by host-a's unlock-auth key")
        case.equal(sha256(statement).hex(), json.loads(details[0]["plain_jcs"])["request_hash"], "the request U's hints seal")
        grant = next(c for c in ops if c["name"] == "unlock_answer_grant")["message"]["data"]["grant"]
        case.equal(grant, grants["by-dev-mac"]["wire"], "the grant is custody-v1.json's by-dev-mac")
        get = next(c for c in ops if c["name"] == "unlock_get")["message"]["data"]
        case.equal((pending["re"], pending["unlock_id"]), (get["id"], get["unlock_id"]), "the pending answers the get")

    for c in data["unlock_cross_kind"]:
        with report.case(file, f"unlock_cross_kind {c['name']}") as case:
            source = data[c["from"]]
            wire = source[c["index"]] if "index" in c else source
            body = wire["body"]
            own = {"unlock_requested": "unlock", "open": "approval", "resolved": "approval"}[c["from"]]
            case.check(own != c["verifier"], "another kind's verifier")
            if own == "unlock":
                case.equal(unlock_hint_verdict(wire, now, "client", log, UnlockBook()), "accepted", "its own kind's verifier takes it")
            else:
                case.check(approval_hint_shaped(body), "shaped as its own kind")
            for verifier in ("client", "relay"):
                if c["verifier"] == "unlock":
                    got = unlock_hint_verdict(wire, now, verifier, log, UnlockBook())
                else:
                    got = "accepted" if approval_hint_shaped(body) else "malformed"
                case.equal(got, c["code"], f"{c['verifier']} verifier ({verifier})")
    with report.case(file, "unlock_cross_kind: coverage") as case:
        pairs = {(c["from"] if c["from"] != "resolved" else "open", c["verifier"]) for c in data["unlock_cross_kind"]}
        case.check({("unlock_requested", "approval"), ("open", "unlock")} <= pairs, "every kind to every other kind's verifier")

    with report.case(file, "unlock_requested_invalid_acks") as case:
        for c in data["unlock_requested_invalid_acks"]:
            case.check(not unlock_ack_ok(c["ack"]), f"{c['name']}: refused")
        case.check(len(data["unlock_requested_invalid_acks"]) >= 11, "eleven refused forms")

    with report.case(file, "unlock_errors") as case:
        got = []
        for e in data["unlock_errors"]:
            d = unlock_data(e, "error", ["id", "re", "code", "detail"])
            case.check(d is not None and _uuid4(d["id"]) and _uuid4(d["re"]) and service_text_ok(d["detail"]), f"{e['data'].get('code')}: error{{id, re, code, detail}}")
            got.append(e["data"]["code"])
        case.equal(sorted(got), sorted(UNLOCK_ERRORS), "forbidden, stale_target, invalid_request, unsupported_version")

    for c in data["unlock_same_answers"]:
        with report.case(file, f"unlock_same_answers {c['name']}") as case:
            b = json.loads(c["b_raw"], object_pairs_hook=_no_duplicates) if "b_raw" in c else c["b"]
            case.check(unlock_op_ok("unlock_answer", c["a"]) and unlock_op_ok("unlock_answer", b), "both are answers")
            case.equal(unlock_answer_digest(c["a"]), c["a_digest_hex"], "a's digest")
            case.equal(unlock_answer_digest(c["a"]) == unlock_answer_digest(b), c["same"], "the same answer" if c["same"] else "another answer")
            if c["same"]:
                case.check(c["a"]["data"]["id"] != b["data"]["id"], "a resend's fresh id")


# The key_needed hints (K rotation v2, e2e-encryption.md "K rotation v2
# (#234)", "The key_needed push hint"; Atem's readings, for Astation's
# confirmation on #234), read here from the contract: the hint's fields, the
# host's signature and binding against log L, its window (after created_at,
# by at most 900 s), each verifier's skew rule, staleness, the book (a
# resolved dominates its need's opens; the same identity with other bytes a
# duplicate), its sealed part and the sealed {kid, need}.
#
# The cred_requested hints (designs/credentials.md "Requests") differ in
# their kind, their id field, a resolved hint's reasons and the sealed
# plaintext (the whole access request): the same rules read both.
class EpisodeKind(NamedTuple):
    """A hint of one 15-minute episode: its kind, its id's field and the
    reasons a resolved hint gives."""

    kind: str
    id: str
    reasons: tuple


KEY_NEEDED = EpisodeKind("key_needed", "need_id", ("applied", "ended"))
CRED_REQUESTED = EpisodeKind("cred_requested", "request_id", ("approved", "denied", "ended"))
EPISODE_WINDOW_MS = 900_000
EPISODE_BASE_KEYS = {
    "type", "v", "kind", "account_id", "genesis_hash", "host_id", "host_trust_gen",
    "created_at", "expires_at", "state",
}
KEY_NEEDS = ("grant", "state", "on")
EPISODE_REFUSALS = ("malformed", "binding", "bad_signature", "invalid_times", "skew", "stale", "bad_sealed", "duplicate")


def episode_identity(of, body):
    """(account, genesis, host, generation, id, state, device or None)."""
    device = body["recipient"]["device_id"] if body["state"] == "open" else None
    return (body["account_id"], body["genesis_hash"], body["host_id"], body["host_trust_gen"], body[of.id], body["state"], device)


def episode_hint_verdict(of, wire, now, verifier, log, book):
    """What `verifier` ("client" or "relay") makes of a hint `of` a kind at `now`,
    after the hints in `book` (an UnlockBook: the same rules): a refusal's
    code, or accepted, idempotent, ignored_after_resolved."""
    account, genesis, hosts = log
    body = wire.get("body")
    if not isinstance(body, dict) or body.get("type") != "atem-push-hint" or body.get("kind") != of.kind:
        return "malformed"
    state = body.get("state")
    own = {"open": {"recipient", "sealed_hash"}, "resolved": {"reason", "resolved_at"}}.get(state)
    if own is None or set(body) != EPISODE_BASE_KEYS | {of.id} | own:
        return "malformed"
    if not (
        isinstance(body["account_id"], str) and body["account_id"]
        and isinstance(body["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["genesis_hash"])
        and isinstance(body["host_id"], str) and body["host_id"]
        and _unlock_nat(body["host_trust_gen"]) and body["host_trust_gen"] >= 1
        and isinstance(body[of.id], str) and re.fullmatch(UUID_V4, body[of.id])
        and _unlock_nat(body["created_at"]) and _unlock_nat(body["expires_at"])
    ):
        return "malformed"
    if state == "open":
        r = body["recipient"]
        if not (
            isinstance(r, dict) and sorted(r) == ["device_id", "enc_kid"] and isinstance(r["device_id"], str)
            and isinstance(r["enc_kid"], str) and re.fullmatch(r"[0-9a-f]{16}", r["enc_kid"])
            and isinstance(body["sealed_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["sealed_hash"])
        ):
            return "malformed"
    elif body["reason"] not in of.reasons or not _unlock_nat(body["resolved_at"]):
        return "malformed"
    if body["host_id"] not in hosts:
        return "binding"
    gen, alg, public = hosts[body["host_id"]]
    if not verify(alg, public, b64u_decode(wire["sig"]), enc(["atem-push-hint-v1", jcs(body)])):
        return "bad_signature"
    if body["account_id"] != account or body["genesis_hash"] != genesis or body["host_trust_gen"] != gen:
        return "binding"
    created, expires = body["created_at"], body["expires_at"]
    if not (expires > created and expires - created <= EPISODE_WINDOW_MS):
        return "invalid_times"
    if verifier == "client" and created > now + 300_000:
        return "skew"
    if verifier == "relay" and state == "open" and abs(created - now) > 120_000:
        return "skew"
    if expires + 300_000 <= now:
        return "stale"
    identity = episode_identity(of, body)
    if state == "open" and identity[:5] in book.resolved:
        return "ignored_after_resolved"
    if identity in book.held:
        return "idempotent" if book.held[identity] == wire else "duplicate"
    sealed = "enc" in wire and "ct" in wire
    if state == "open":
        if not sealed or sha256(enc([b64u_decode(wire["enc"]), b64u_decode(wire["ct"])])).hex() != body["sealed_hash"]:
            return "bad_sealed"
    elif "enc" in wire or "ct" in wire:
        return "bad_sealed"
    book.held[identity] = wire
    if state == "resolved":
        book.resolved.add(identity[:5])
    return "accepted"


def relay_receive_episode(of, wire, now, log, book):
    """The relay's verdict on a received hint `of` a kind: bytes it holds are
    idempotent whenever they come (or ignored, an open of a resolved need),
    before any check; else the relay's verification and its book."""
    for identity, held in book.held.items():
        if held == wire:
            return "ignored_after_resolved" if identity[5] == "open" and identity[:5] in book.resolved else "idempotent"
    return episode_hint_verdict(of, wire, now, "relay", log, book)


def episode_ack_ok(of, a):
    """The push_ack entry of a hint `of` a kind, exactly: `kind`, the five identity
    fields read as a hint's, `state`, and `device_id` (a string) on an open
    only (8 and 7 keys)."""
    if not isinstance(a, dict) or a.get("kind") != of.kind:
        return False
    keys = {"kind", "account_id", "genesis_hash", "host_id", "host_trust_gen", of.id, "state"}
    if a.get("state") == "open":
        keys = keys | {"device_id"}
    elif a.get("state") != "resolved":
        return False
    if set(a) != keys:
        return False
    return (
        isinstance(a["account_id"], str) and a["account_id"] != ""
        and isinstance(a["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", a["genesis_hash"]) is not None
        and isinstance(a["host_id"], str) and a["host_id"] != ""
        and _unlock_nat(a["host_trust_gen"]) and a["host_trust_gen"] >= 1
        and _uuid4(a[of.id])
        and (a["state"] != "open" or isinstance(a["device_id"], str))
    )


def key_need_ok(plain, body):
    """A key_needed hint's sealed plaintext: exactly {kid, need}."""
    return (
        sorted(plain) == ["kid", "need"]
        and re.fullmatch(r"[0-9a-f]{8}", plain["kid"]) is not None
        and plain["need"] in KEY_NEEDS
    )


def cred_request_ok(plain, body):
    """A cred_requested hint's sealed plaintext: the access request whose id
    the hint names, by designs/credentials.md's field table. (The two here
    name a reference and a service, and no group: cred-requests-v1.json
    holds every form.)"""
    optional = {"session_id", "group_id", "repo"} & set(plain)
    return (
        set(plain) - optional == {"request_id", "ref", "why", "created_at", "expires_at"}
        and plain["request_id"] == body["request_id"]
        and re.fullmatch(r"[A-Z][A-Z0-9_]*|[a-z0-9][a-z0-9.-]*", plain["ref"]) is not None
        and service_text_ok(plain["why"])
        and re.fullmatch(SESSION_ID, plain.get("session_id", "ses-" + "a" * 12)) is not None
        and "group_id" not in plain
        and ("repo" not in plain or repo_key_ok(plain["repo"]))
        and plain["expires_at"] - plain["created_at"] == 86_400_000
    )


def check_episodes(file, data, report, context, of, prefix, plain_ok):
    """r9-vectors-push-hint's entries `of` a kind: every hint's signing input
    and host signature, enc_kid, seal info from its fields, its sealed part
    opened here and sealed again from ikmE, the plaintext by `plain_ok`;
    each hint's ack entry; every verdict of the refused cases and
    sequences derived here; each kind's verifier refusing the others."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
    replay = Replay([entries[label] for label in LOG_L])
    gens = [g for (h, g) in replay.hosts if h == "host-a"]
    host_key = replay.hosts[("host-a", max(gens))]
    log = (mlog["account_id"], mlog["genesis_hash"], {"host-a": (max(gens), host_key["alg"], b64u_decode(host_key["pub"]))})
    secrets = data["recipient_secrets"]
    now = data["verifier_now"]

    hints = data[of.kind]
    details = data[f"{of.kind}_details"]
    acks = data[f"{of.kind}_acks"]
    with report.case(file, f"{of.kind}: shape") as case:
        case.equal((len(hints), len(details), len(acks)), (5, 5, 5), "five hints, each with its details and ack")
        case.equal([h["body"]["state"] for h in hints], ["open"] * 3 + ["resolved"] * 2, "three opens, then two resolved hints")
        case.equal(len({h["body"][of.id] for h in hints}), 2, "two episodes")
    for i, (wire, d, ack) in enumerate(zip(hints, details, acks)):
        with report.case(file, f"{of.kind}[{i}]") as case:
            body = wire["body"]
            signing_input = enc(["atem-push-hint-v1", jcs(body)])
            case.equal(signing_input.hex(), d["signing_input_hex"], "signing input")
            for verifier in ("client", "relay"):
                case.equal(episode_hint_verdict(of, wire, now, verifier, log, UnlockBook()), "accepted", f"taken by a {verifier} at verifier_now")
            case.equal(body["expires_at"] - body["created_at"], EPISODE_WINDOW_MS, "a 15-minute episode")
            want = {"kind": of.kind, "state": body["state"]}
            want.update({k: body[k] for k in PUSH_KEY_FIELDS + (of.id,)})
            if body["state"] == "open":
                want["device_id"] = body["recipient"]["device_id"]
            case.equal(ack, want, "ack entry (device_id on opens only)")
            case.check(episode_ack_ok(of, ack), "the ack reads")
            if body["state"] == "resolved":
                case.check("enc" not in wire and "ct" not in wire, "no sealed part")
                continue
            device = body["recipient"]["device_id"]
            case.equal(enc_kid(keys.public(device, "enc")), body["recipient"]["enc_kid"], f"{device}'s enc_kid")
            info = enc([
                "atem-push-seal-v1", body["account_id"], unhex(body["genesis_hash"]), body["host_id"],
                u64(body["host_trust_gen"]), of.kind, body[of.id], u64(body["created_at"]),
                u64(body["expires_at"]), device, body["recipient"]["enc_kid"],
            ])
            case.equal(info.hex(), d["info_hex"], "seal info from the body's fields (11 fields)")
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            case.equal((enc_bytes.hex(), ct.hex()), (d["enc_hex"], d["ct_hex"]), "enc and ct")
            case.equal(sha256(enc([enc_bytes, ct])).hex(), body["sealed_hash"], "sealed_hash = SHA-256(enc([enc, ct]))")
            plain = hpke_open(unhex(secrets[device]), enc_bytes, ct, info)
            case.equal(plain.decode(), d["plain_jcs"], f"opens for {device}")
            parsed = json.loads(plain, object_pairs_hook=_no_duplicates)
            case.check(plain_ok(parsed, body), "the plaintext of its kind")
            case.equal(jcs(parsed), plain.decode(), "the plaintext is canonical")
            case.equal(sha256(enc(["atem-r9-test-ikm", d["ikm_label"]])).hex(), d["ikmE_hex"], "ikmE from its label")
            case.equal(hpke_seal(keys.public(device, "enc"), info, plain, unhex(d["ikmE_hex"])), (enc_bytes, ct), "sealed again from ikmE")

    invalid = data[f"{of.kind}_invalid"]
    seen = set()
    for c in invalid:
        with report.case(file, f"{of.kind}_invalid {c['name']}") as case:
            for verifier in ("client", "relay"):
                book = UnlockBook()
                for i in c["book"]:
                    case.equal(episode_hint_verdict(of, hints[i], c["now"], verifier, log, book), "accepted", f"book: {of.kind}[{i}]")
                got = episode_hint_verdict(of, c["hint"], c["now"], verifier, log, book)
                case.equal(got, c[verifier], f"{verifier}: {c['reason']}")
                seen.add(got)
    with report.case(file, f"{of.kind}_invalid: coverage") as case:
        case.check(set(EPISODE_REFUSALS) <= seen, "every refusal", f"missing {sorted(set(EPISODE_REFUSALS) - seen)}")
        case.check(any(c["client"] != c["relay"] for c in invalid), "a case the two verifiers judge apart")

    for s in data[f"{of.kind}_sequences"]:
        with report.case(file, f"{of.kind}_sequences {s['name']}") as case:
            book = UnlockBook()
            got = [relay_receive_episode(of, hints[i], now, log, book) for i in s["hints"]]
            case.equal(got, s["verdicts"], "the relay's verdicts in order")

    verdicts = {
        "approval": lambda w, v: "accepted" if approval_hint_shaped(w["body"]) else "malformed",
        "unlock": lambda w, v: unlock_hint_verdict(w, now, v, log, UnlockBook()),
        "task": lambda w, v: task_hint_verdict(w, now, v, log, TaskBook()),
        "key": lambda w, v: episode_hint_verdict(KEY_NEEDED, w, now, v, log, UnlockBook()),
        "cred": lambda w, v: episode_hint_verdict(CRED_REQUESTED, w, now, v, log, UnlockBook()),
        "astation_message": lambda w, v: astation_message_hint_verdict(w, now, v, log, {}),
    }
    for c in data[f"{prefix}_cross_kind"]:
        with report.case(file, f"{prefix}_cross_kind {c['name']}") as case:
            source = data[c["from"]]
            wire = source[c["index"]] if "index" in c else source
            for verifier in ("client", "relay"):
                case.equal(verdicts[c["verifier"]](wire, verifier), c["code"], f"{c['verifier']} verifier ({verifier})")

    with report.case(file, f"{of.kind}_invalid_acks") as case:
        for c in data[f"{of.kind}_invalid_acks"]:
            case.check(not episode_ack_ok(of, c["ack"]), f"{c['name']}: refused")
        case.check(len(data[f"{of.kind}_invalid_acks"]) >= 11, "eleven refused forms")


# The astation_message hints (designs/messages-and-tasks.md §4.3): an
# agent's message to the people in Astation, one hint to each native member
# holding `manage` at the host's committed head, read here from the
# contract: a task hint's twelve fields with this kind, the host's
# signature and binding against log L, its window (after created_at, by at
# most 900 s), each verifier's skew rule, staleness, the book (one hint per
# `hint_id` and device; no hint follows a message's first, so nothing
# dominates one: the same bytes again are idempotent, any other hint for
# that pair, another `created_at` included, a duplicate), its sealed part:
# jcs of {from_session?, message_id, text}.
ASTATION_MESSAGE_KIND = "astation_message"
ASTATION_MESSAGE_REFUSALS = ("malformed", "binding", "bad_signature", "invalid_times", "skew", "stale", "bad_sealed", "duplicate")


def astation_message_pair(body):
    """What a book keeps one hint for: the message's `hint_id` under its
    host (account, genesis, host, generation) and the device. Not the
    `created_at`: another hint for the pair is a duplicate, not a new hint."""
    return (
        body["account_id"], body["genesis_hash"], body["host_id"], body["host_trust_gen"],
        body["hint_id"], body["recipient"]["device_id"],
    )


def astation_message_hint_verdict(wire, now, verifier, log, held):
    """What `verifier` ("client" or "relay") makes of an astation_message
    hint at `now`, after the hints in `held` (`astation_message_pair` ->
    the bytes taken):
    a refusal's code, or accepted, or idempotent. `log` is (account, genesis
    hex, {host_id: (newest generation, alg, public)})."""
    account, genesis, hosts = log
    body = wire.get("body")
    if not isinstance(body, dict) or body.get("type") != "atem-push-hint" or body.get("kind") != ASTATION_MESSAGE_KIND:
        return "malformed"
    if set(body) != TASK_HINT_KEYS:
        return "malformed"
    r = body["recipient"]
    if not (
        type(body["v"]) is int and body["v"] == 1
        and isinstance(body["account_id"], str) and body["account_id"]
        and isinstance(body["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["genesis_hash"])
        and isinstance(body["host_id"], str) and body["host_id"]
        and _unlock_nat(body["host_trust_gen"]) and body["host_trust_gen"] >= 1
        and isinstance(body["hint_id"], str) and re.fullmatch(UUID_V4, body["hint_id"])
        and _unlock_nat(body["created_at"]) and _unlock_nat(body["expires_at"])
        and isinstance(r, dict) and sorted(r) == ["device_id", "enc_kid"] and isinstance(r["device_id"], str)
        and isinstance(r["enc_kid"], str) and re.fullmatch(r"[0-9a-f]{16}", r["enc_kid"])
        and isinstance(body["sealed_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", body["sealed_hash"])
    ):
        return "malformed"
    # The host's newest key signs it; then the binding to the verifier's log.
    if body["host_id"] not in hosts:
        return "binding"
    gen, alg, public = hosts[body["host_id"]]
    if not verify(alg, public, b64u_decode(wire["sig"]), enc(["atem-push-hint-v1", jcs(body)])):
        return "bad_signature"
    if body["account_id"] != account or body["genesis_hash"] != genesis or body["host_trust_gen"] != gen:
        return "binding"
    created, expires = body["created_at"], body["expires_at"]
    if not (expires > created and expires - created <= 900_000):
        return "invalid_times"
    if verifier == "client" and created > now + 300_000:
        return "skew"
    if verifier == "relay" and abs(created - now) > 120_000:
        return "skew"
    if expires + 300_000 <= now:
        return "stale"
    pair = astation_message_pair(body)
    if pair in held:
        return "idempotent" if held[pair] == wire else "duplicate"
    if "enc" not in wire or "ct" not in wire or sha256(enc([b64u_decode(wire["enc"]), b64u_decode(wire["ct"])])).hex() != body["sealed_hash"]:
        return "bad_sealed"
    held[pair] = wire
    return "accepted"


def relay_receive_astation_message(wire, now, log, held):
    """The relay's verdict on a received astation_message hint: bytes it
    holds are idempotent whenever they come, before any check; else the
    relay's verification and its book."""
    if any(taken == wire for taken in held.values()):
        return "idempotent"
    return astation_message_hint_verdict(wire, now, "relay", log, held)


def astation_message_facts_ok(facts):
    """An astation_message hint's sealed facts: exactly {message_id, text}
    with an optional from_session; a lowercase UUID v4 message, a session id
    (absent when no session sent it, never null), and the start of the
    message's text under the task hint detail's rules: at most 256 bytes
    with no control (Cc) or format (Cf) character, empty allowed."""
    return (
        isinstance(facts, dict)
        and set(facts) in ({"message_id", "text"}, {"message_id", "text", "from_session"})
        and all(isinstance(facts[k], str) for k in facts)
        and re.fullmatch(UUID_V4, facts["message_id"]) is not None
        and ("from_session" not in facts or re.fullmatch(SESSION_ID, facts["from_session"]) is not None)
        and len(facts["text"].encode()) <= 256
        and not any(is_control(c) or is_format(c) for c in facts["text"])
    )


def astation_message_ack_ok(a):
    """An astation_message hint's push_ack entry, exactly: `kind`, the five
    identity fields read as a hint's, the hint's `created_at` and
    `device_id` (a task hint's ack with this kind)."""
    keys = {"kind", "account_id", "genesis_hash", "host_id", "host_trust_gen", "hint_id", "created_at", "device_id"}
    if not isinstance(a, dict) or a.get("kind") != ASTATION_MESSAGE_KIND or set(a) != keys:
        return False
    return (
        isinstance(a["account_id"], str) and a["account_id"] != ""
        and isinstance(a["genesis_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", a["genesis_hash"]) is not None
        and isinstance(a["host_id"], str) and a["host_id"] != ""
        and _unlock_nat(a["host_trust_gen"]) and a["host_trust_gen"] >= 1
        and _uuid4(a["hint_id"])
        and _unlock_nat(a["created_at"])
        and isinstance(a["device_id"], str)
    )


def managers_of(bodies):
    """The native members holding `manage` once `bodies` (a chain from its
    genesis, each entry in effect) applied: where a message's hints go."""
    roles = {}
    for body in bodies:
        action = body["action"]
        if action in ("genesis", "add", "recovery_add"):
            member = body["member"]
            roles[member["device_id"]] = member["roles"] if member["kind"] == "native" else []
        elif action == "set_roles" and body["device_id"] in roles and roles[body["device_id"]] != []:
            roles[body["device_id"]] = body["roles"]
        elif action == "remove":
            roles.pop(body["device_id"], None)
    return sorted(device for device, held in roles.items() if "manage" in held)


def check_astation_message(file, data, report, context):
    """r9-vectors-push-hint's astation_message entries: every hint's signing
    input and host signature, enc_kid, seal info from its fields, its sealed
    part opened here and sealed again from ikmE, the facts exactly
    {from_session?, message_id, text} and within their rules; a message's
    hints one to each manager of log L; each hint's ack entry; every verdict
    of the refused cases and sequences derived here; the refused facts; each
    kind's verifier refusing the others; the acks that don't read."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
    chain = [entries[label] for label in LOG_L]
    replay = Replay(chain)
    gens = [g for (h, g) in replay.hosts if h == "host-a"]
    host_key = replay.hosts[("host-a", max(gens))]
    log = (mlog["account_id"], mlog["genesis_hash"], {"host-a": (max(gens), host_key["alg"], b64u_decode(host_key["pub"]))})
    secrets = data["recipient_secrets"]
    now = data["verifier_now"]

    def seal_info(body, device):
        return enc([
            "atem-push-seal-v1", body["account_id"], unhex(body["genesis_hash"]), body["host_id"],
            u64(body["host_trust_gen"]), ASTATION_MESSAGE_KIND, body["hint_id"], u64(body["created_at"]),
            u64(body["expires_at"]), device, body["recipient"]["enc_kid"],
        ])

    hints = data["astation_message"]
    details = data["astation_message_details"]
    acks = data["astation_message_acks"]
    with report.case(file, "astation_message: shape") as case:
        case.equal((len(hints), len(details), len(acks)), (4, 4, 4), "four hints, each with its details and ack")
        b = [h["body"] for h in hints]
        f = [d["facts"] for d in details]
        case.equal(f[0], f[1], "hints 0 and 1: one message")
        case.equal(b[0]["hint_id"], b[1]["hint_id"], "one hint_id for the message, the same in every recipient's hint")
        case.equal(sorted(x["recipient"]["device_id"] for x in b[:2]), managers_of(chain), "one hint to each native member holding manage at log L's head")
        case.check(f[2]["message_id"] != f[0]["message_id"] and b[2]["hint_id"] != b[0]["hint_id"], "hint 2: another message")
        case.check(not any(x["hint_id"] == y["message_id"] for x in b for y in f), "a hint_id is never a message's id")
        case.check("from_session" in f[0] and "from_session" not in f[2], "a session's message, and one from the owner's terminal")
        case.check(
            astation_message_pair(b[3]) == astation_message_pair(b[0]) and b[3]["created_at"] != b[0]["created_at"] and f[3] == f[0],
            "hint 3: hint 0's hint_id and device with another created_at",
        )
        case.check(all(x["expires_at"] - x["created_at"] == 900_000 for x in b), "a window of exactly 900000 ms")
        case.equal(len(f[2]["text"].encode()), 256, "a text at the bound")
    for i, (wire, d, ack) in enumerate(zip(hints, details, acks)):
        with report.case(file, f"astation_message[{i}]") as case:
            body = wire["body"]
            signing_input = enc(["atem-push-hint-v1", jcs(body)])
            case.equal(signing_input.hex(), d["signing_input_hex"], "signing input")
            case.check(len(jcs(body).encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            for verifier in ("client", "relay"):
                case.equal(astation_message_hint_verdict(wire, now, verifier, log, {}), "accepted", f"taken by a {verifier} at verifier_now")
            case.check(not any(k in body for k in ("message_id", "from_session", "text", "task_id", "state", "detail")), "no sealed fact or other kind's field in the clear")
            want = {"kind": ASTATION_MESSAGE_KIND, "created_at": body["created_at"], "device_id": body["recipient"]["device_id"]}
            want.update({k: body[k] for k in PUSH_KEY_FIELDS + ("hint_id",)})
            case.equal(ack, want, "ack entry")
            case.check(astation_message_ack_ok(ack), "the ack reads")
            device = body["recipient"]["device_id"]
            case.equal((device, body["recipient"]["enc_kid"], body["sealed_hash"]), (d["device_id"], d["enc_kid"], d["sealed_hash"]), "the recipient and the sealed hash")
            case.equal(enc_kid(keys.public(device, "enc")), body["recipient"]["enc_kid"], f"{device}'s enc_kid")
            info = seal_info(body, device)
            case.equal(info.hex(), d["info_hex"], "seal info from the body's fields (11 fields)")
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            case.equal((enc_bytes.hex(), ct.hex()), (d["enc_hex"], d["ct_hex"]), "enc and ct")
            case.equal(sha256(enc([enc_bytes, ct])).hex(), body["sealed_hash"], "sealed_hash = SHA-256(enc([enc, ct]))")
            plain = hpke_open(unhex(secrets[device]), enc_bytes, ct, info)
            case.equal(plain.decode(), d["plain_jcs"], f"opens for {device}")
            parsed = json.loads(plain, object_pairs_hook=_no_duplicates)
            case.equal(parsed, d["facts"], "the facts")
            case.equal(jcs(parsed), plain.decode(), "the plaintext is canonical")
            case.check(astation_message_facts_ok(parsed), "exactly {from_session?, message_id, text}, within their rules")
            other = "dev-mac" if device == "dev-phone" else "dev-phone"
            try:
                hpke_open(unhex(secrets[other]), enc_bytes, ct, info)
                case.fail(f"{other} opened it")
            except Exception:
                case.check(True, f"{other} can't open it")
            case.equal(sha256(enc(["atem-r9-test-ikm", d["ikm_label"]])).hex(), d["ikmE_hex"], "ikmE from its label")
            case.equal(hpke_seal(keys.public(device, "enc"), info, plain, unhex(d["ikmE_hex"])), (enc_bytes, ct), "sealed again from ikmE: the same enc and ct")

    invalid = data["astation_message_invalid"]
    seen = set()
    for c in invalid:
        with report.case(file, f"astation_message_invalid {c['name']}") as case:
            for verifier in ("client", "relay"):
                held = {}
                for i in c["book"]:
                    case.equal(astation_message_hint_verdict(hints[i], c["now"], verifier, log, held), "accepted", f"book: astation_message[{i}]")
                got = astation_message_hint_verdict(c["hint"], c["now"], verifier, log, held)
                case.equal(got, c[verifier], f"{verifier}: {c['reason']}")
                seen.add(got)
            if "enc" in c["hint"] and c["client"] not in ("bad_sealed", "duplicate") and c["hint"] not in hints:
                case.check(c["hint"]["enc"] == hints[0]["enc"] and c["hint"]["ct"] == hints[0]["ct"], "astation_message[0]'s envelope")
    with report.case(file, "astation_message_invalid: coverage") as case:
        case.check(set(ASTATION_MESSAGE_REFUSALS) <= seen, "every refusal", f"missing {sorted(set(ASTATION_MESSAGE_REFUSALS) - seen)}")
        case.check("idempotent" in seen, "the same bytes again")
        case.check("ignored_after_resolved" not in seen, "nothing dominates a message's hint")
        case.check(any(c["client"] != c["relay"] for c in invalid), "a case the two verifiers judge apart")

    for c in data["astation_message_invalid_facts"]:
        with report.case(file, f"astation_message_invalid_facts {c['name']}") as case:
            wire = c["hint"]
            body = wire["body"]
            for verifier in ("client", "relay"):
                case.equal(astation_message_hint_verdict(wire, now, verifier, log, {}), "accepted", f"taken by a {verifier}")
            case.equal(c["code"], "malformed", "refused at open as malformed")
            device = c["device_id"]
            case.equal(body["recipient"]["device_id"], device, "the recipient")
            info = seal_info(body, device)
            case.equal(info.hex(), c["info_hex"], "seal info from the body's fields")
            plain = hpke_open(unhex(secrets[device]), b64u_decode(wire["enc"]), b64u_decode(wire["ct"]), info)
            # Read back, not built with jcs: one case's facts hold a null.
            case.equal(json.loads(plain, object_pairs_hook=_no_duplicates), c["facts"], "opens to exactly the stated facts")
            case.check(not astation_message_facts_ok(c["facts"]), "facts a reader refuses")
    with report.case(file, "astation_message_invalid_facts: coverage") as case:
        facts = [c["facts"] for c in data["astation_message_invalid_facts"]]
        case.check(any(isinstance(f.get("text"), str) and len(f["text"].encode()) == 257 for f in facts), "a text one byte over")
        case.check(any("from_session" in f and f["from_session"] is None for f in facts), "a null from_session")
        case.check(any(task_facts_ok(f) for f in facts), "a task hint's facts")

    for s in data["astation_message_sequences"]:
        with report.case(file, f"astation_message_sequences {s['name']}") as case:
            held = {}
            got = [relay_receive_astation_message(hints[i], now, log, held) for i in s["hints"]]
            case.equal(got, s["verdicts"], "the relay's verdicts in order")
    with report.case(file, "astation_message_sequences: coverage") as case:
        orders = [s["hints"] for s in data["astation_message_sequences"] if "duplicate" in s["verdicts"]]
        case.check(
            any(o.index(0) < o.index(3) for o in orders) and any(o.index(3) < o.index(0) for o in orders),
            "another created_at for a hint_id and device is a duplicate, whichever came first",
        )

    verdicts = {
        "approval": lambda w, v: "accepted" if approval_hint_shaped(w["body"]) else "malformed",
        "unlock": lambda w, v: unlock_hint_verdict(w, now, v, log, UnlockBook()),
        "task": lambda w, v: task_hint_verdict(w, now, v, log, TaskBook()),
        "key": lambda w, v: episode_hint_verdict(KEY_NEEDED, w, now, v, log, UnlockBook()),
        "astation_message": lambda w, v: astation_message_hint_verdict(w, now, v, log, {}),
    }
    own = {
        "astation_message": "astation_message", "open": "approval", "resolved": "approval",
        "unlock_requested": "unlock", "task_status": "task", "key_needed": "key",
    }
    for c in data["astation_message_cross_kind"]:
        with report.case(file, f"astation_message_cross_kind {c['name']}") as case:
            source = data[c["from"]]
            wire = source[c["index"]] if "index" in c else source
            case.check(own[c["from"]] != c["verifier"], "another kind's verifier")
            for verifier in ("client", "relay"):
                case.equal(verdicts[own[c["from"]]](wire, verifier), "accepted", f"its own verifier takes it ({verifier})")
                case.equal(verdicts[c["verifier"]](wire, verifier), c["code"], f"{c['verifier']} verifier ({verifier})")
    with report.case(file, "astation_message_cross_kind: coverage") as case:
        pairs = {(own[c["from"]], c["verifier"]) for c in data["astation_message_cross_kind"]}
        others = set(verdicts) - {ASTATION_MESSAGE_KIND}
        case.check(
            {(ASTATION_MESSAGE_KIND, k) for k in others} | {(k, ASTATION_MESSAGE_KIND) for k in others} <= pairs,
            "this kind to every other kind's verifier, and every other kind to this one's",
        )

    with report.case(file, "astation_message_invalid_acks") as case:
        for c in data["astation_message_invalid_acks"]:
            case.check(not astation_message_ack_ok(c["ack"]), f"{c['name']}: refused")
        case.check(len(data["astation_message_invalid_acks"]) >= 9, "nine refused forms")


# keys/keys-v1.json (K rotation v2): the host.keys ops' messages read again
# by readers written here (not scripts/gen-key-vectors.py's), every
# statement's signature checked against its signer's auth_key in the
# file's keys, every grant's seal opened with the host's device key, and
# the migration reports' proofs.
KEY_CODES = (
    "malformed", "signer_unknown", "signer_not_p256", "signer_not_manager", "bad_signature", "mismatch",
    "kid_not_listed", "not_current_kid", "locked", "open_failed", "key_conflict",
)
KEY_PENDING = ("signer_unknown", "kid_not_listed", "locked")


def _kid(v):
    return isinstance(v, str) and re.fullmatch(r"[0-9a-f]{8}", v) is not None


def _keys_data(text, op, required, optional=()):
    try:
        m = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=lambda s: (_ for _ in ()).throw(ValueError(s)))
    except Exception:
        return None
    if not isinstance(m, dict) or sorted(m) != ["data", "type"] or m["type"] != "session":
        return None
    d = m["data"]
    if not isinstance(d, dict) or d.get("op") != op or not (isinstance(d.get("v"), int) and not isinstance(d.get("v"), bool) and d["v"] == 1):
        return None
    rest = set(d) - {"v", "op"}
    if not (set(required) <= rest <= set(required) | set(optional)):
        return None
    return d


def _signed_ok(v):
    return isinstance(v, dict) and sorted(v) == ["signature", "statement"] and std_b64(v["statement"], 1024) is not None and std_b64(v["signature"], 1024) is not None


def _grant_wire_ok(v):
    return (isinstance(v, dict) and sorted(v) == ["ciphertext", "encapped_key", "grant"] and _signed_ok(v["grant"])
            and std_b64(v["encapped_key"], 1024) is not None and std_b64(v["ciphertext"], 1024) is not None)


def key_op_ok(op, text):
    if op == "key_get":
        d = _keys_data(text, "key_get", ["id"])
        return d is not None and _uuid4(d["id"])
    if op == "key_put":
        d = _keys_data(text, "key_put", ["id", "grants"], ["state"])
        if d is None or not _uuid4(d["id"]) or not isinstance(d["grants"], list) or len(d["grants"]) > 8:
            return False
        if "state" in d and not _signed_ok(d["state"]):
            return False
        return all(_grant_wire_ok(g) for g in d["grants"]) and ("state" in d or len(d["grants"]) > 0)
    if op == "key_put_result":
        d = _keys_data(text, "key_put_result", ["id", "re", "grants"], ["state"])
        if d is None or not (_uuid4(d["id"]) and _uuid4(d["re"])) or not isinstance(d["grants"], list) or len(d["grants"]) > 8:
            return False

        def item(v):
            if not isinstance(v, dict) or "outcome" not in v or not set(v) <= {"outcome", "code", "detail"}:
                return False
            o, c = v["outcome"], v.get("code")
            # applied and duplicate carry no code at all (never `null`).
            code_ok = (o in ("applied", "duplicate") and "code" not in v) or (o == "pending" and c in KEY_PENDING) or (
                o == "refused" and c in KEY_CODES and c not in KEY_PENDING)
            return code_ok and ("detail" not in v or service_text_ok(v["detail"]))

        items = ([d["state"]] if "state" in d else []) + d["grants"]
        return all(item(v) for v in items) and len(items) > 0
    if op == "key_info":
        d = _keys_data(text, "key_info", ["id", "re", "device_id", "device_pub", "head", "current_kid", "locked", "held",
                                          "lacking", "state", "need", "pending", "migration"])
        if d is None or not (_uuid4(d["id"]) and _uuid4(d["re"])):
            return False
        if not (isinstance(d["device_id"], str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", d["device_id"])):
            return False
        pub = std_b64(d["device_pub"], 32)
        if pub is None or len(pub) != 32:
            return False
        h = d["head"]
        if not (isinstance(h, dict) and sorted(h) == ["hash", "seq"] and isinstance(h["seq"], int) and not isinstance(h["seq"], bool)
                and h["seq"] >= 1 and isinstance(h["hash"], str) and re.fullmatch(r"[0-9a-f]{64}", h["hash"])):
            return False
        cur, lack, held, st, need, mig = d["current_kid"], d["lacking"], d["held"], d["state"], d["need"], d["migration"]
        if any(k is not None and not _kid(k) for k in (cur, lack)) or not isinstance(d["locked"], bool):
            return False
        if not (isinstance(held, list) and len(held) <= 8 and all(_kid(k) for k in held) and len(set(held)) == len(held)):
            return False
        if st is not None and not (isinstance(st, dict) and sorted(st) == ["kid", "mode"] and _kid(st["kid"]) and st["mode"] in ("enabling", "on")):
            return False
        if need not in (None, "grant", "state", "on"):
            return False
        if not (isinstance(d["pending"], int) and not isinstance(d["pending"], bool) and 0 <= d["pending"] <= 8):
            return False
        if mig is not None and not (isinstance(mig, dict) and sorted(mig) == ["key_proof", "kid", "remaining", "state_hash"] and _kid(mig["kid"])
                                    and isinstance(mig["state_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", mig["state_hash"])
                                    and isinstance(mig["remaining"], int) and not isinstance(mig["remaining"], bool)
                                    and 0 <= mig["remaining"] <= 2 ** 53 - 1
                                    and isinstance(mig["key_proof"], str) and re.fullmatch(r"[0-9a-f]{64}", mig["key_proof"])):
            return False
        if cur is None:
            return not held and lack is None and st is None and need is None and mig is None
        rules = [
            not (d["locked"] and (held or lack is not None or need is not None)),
            lack is None or (lack == cur and lack not in held),
            d["locked"] or lack is not None or cur in held,
            st is None or st["kid"] == cur,
            mig is None or (st is not None and st["mode"] == "enabling" and st["kid"] == mig["kid"]),
            need != "grant" or lack is not None,
            need != "state" or (lack is None and st is None),
            need != "on" or (lack is None and mig is not None and mig["remaining"] == 0),
        ]
        return all(rules)
    raise ValueError(op)


def _key_dec(data):
    """`enc`'s fields back, or None when the bytes aren't exactly them."""
    out, at = [], 0
    while at < len(data):
        if at + 4 > len(data):
            return None
        n = int.from_bytes(data[at:at + 4], "big")
        at += 4
        if at + n > len(data):
            return None
        out.append(data[at:at + n])
        at += n
    return out


def _key_signature(case, keys, signer, signature, message):
    """A statement's or grant's signature, derived from the file's keys:
    by its named signer's key (P-256 with low S, or Ed25519 for an Ed25519
    manager's), else explained: a high S whose low-S twin is the signer's,
    another file key's signature, or a placeholder no file key made.
    Returns whether it is the named signer's."""
    k = keys.get(signer)
    if k is not None and "auth_alg" in k and verify(k["auth_alg"], unhex(k["auth_pub"]), signature, message):
        case.check(True, f"signed by {signer}'s auth_key")
        return True
    if k is not None and k.get("auth_alg") == "p256" and len(signature) == 64:
        r, s_ = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        if s_ > P256_N // 2 and verify("p256", unhex(k["auth_pub"]), signature[:32] + (P256_N - s_).to_bytes(32, "big"), message):
            case.check(True, f"a high S of {signer}'s signature: refused")
            return False
    others = [n for n, o in keys.items() if n != signer and "auth_alg" in o and verify(o["auth_alg"], unhex(o["auth_pub"]), signature, message)]
    if others:
        case.check(len(others) == 1, f"signed by {others[0]}'s key, not {signer}'s: refused")
        return False
    case.check(signature in (b"\x00" * 64, b"\x01" * 64), f"a placeholder signature for {signer} (no file key made it)")
    return False


def check_key_ops(file, data, report, context):
    """keys/keys-v1.json: each op case read by its reader here; each
    statement and grant, its expectation derived from its own fields and
    the file's keys: its label and fields, its signature (by its named
    signer, or why not), and for a grant its seal: opened with host-a's
    device key under the info its fields give (32 bytes: one of the file's
    keys), or why not (sealed to another file key, under another info, or
    changed after signing); each migration report's proof and each check."""
    keys = data["inputs"]["keys"]
    account = data["inputs"]["account_id"]
    host_pub = unhex(data["inputs"]["host"]["device_pub"])
    device = unhex(data["inputs"]["host"]["device_secret"])
    file_k = {v["secret"]: kid for kid, v in data["inputs"]["k"].items()}
    file_k[data["inputs"]["other_k"]["secret"]] = "K-other"
    for op in ("key_get", "key_info", "key_put", "key_put_result"):
        cases = data["key_ops"][op]
        for c in cases:
            with report.case(file, f"key_ops {op} {c['name']}") as case:
                case.equal(key_op_ok(op, c["text"]), c["valid"], "read" if c["valid"] else "refused")
        with report.case(file, f"key_ops {op}: coverage") as case:
            case.equal({c["valid"] for c in cases}, {True, False}, "read and refused forms")
    signed = 0
    for r in data["statements"]:
        statement, signature = unhex(r["statement_hex"]), unhex(r["signature_hex"])
        with report.case(file, f"statement {r['name']}") as case:
            f = _key_dec(statement)
            case.equal(sha256(statement).hex(), r["state_hash"], "state_hash = SHA-256(statement)")
            if f is None or not f or f[0] != b"atem-account-state-v2":
                case.check(f is not None and f and f[0] != b"atem-account-state-v2", "another label: malformed")
                continue
            if len(f) == 5:
                mode, kid = f[3].decode("utf-8", "replace"), f[4].decode("utf-8", "replace")
                valid = mode in ("enabling", "on") and _kid(kid) and f[1] != b""
                case.check(True, "five fields" + ("" if valid else f" (mode {mode!r}, kid {kid!r}: malformed)"))
                case.equal(f[2].decode(), r["signer"], "the signer it names")
            if _key_signature(case, keys, r["signer"], signature, statement):
                signed += 1
            case.check(len(case.done) >= 2, "something checked")
    device_secrets = {n: unhex(o["enc_secret"]) for n, o in keys.items() if "enc_secret" in o}
    opened_count = 0
    for r in data["grants"]:
        statement, signature = unhex(r["statement_hex"]), unhex(r["signature_hex"])
        enc_key, ct, info_hex = unhex(r["encapped_key_hex"]), unhex(r["ciphertext_hex"]), r["info_hex"]
        with report.case(file, f"grant {r['name']}") as case:
            case.equal(sha256(enc([enc_key, ct])).hex(), r["sealed_hash"], "sealed_hash = SHA-256(enc([enc, ct]))")
            f = _key_dec(statement)
            if f is None or not f or f[0] != b"atem-grant-v2" or len(f) != 7:
                case.check(f is not None and f and f[0] != b"atem-grant-v2", "another label: malformed")
                continue
            g_account, g_signer, g_device = (x.decode() for x in f[1:4])
            g_pub, g_kid, g_sh = f[4], f[5].decode(), f[6]
            case.equal(g_signer, r["signer"], "the signer it names")
            if g_account != account:
                case.check(True, f"names another account ({g_account}): mismatch")
            if g_device != "host-a":
                case.check(True, f"names another device ({g_device}): mismatch")
            if g_pub != host_pub:
                case.check(True, "names another device key: mismatch")
            if g_sh != sha256(enc([enc_key, ct])):
                case.check(True, "its sealed_hash isn't the seal's (changed after signing): mismatch")
            if _key_signature(case, keys, r["signer"], signature, statement):
                signed += 1
            info = enc(["atem-grant-info-v2", g_account, g_device, g_pub, g_kid])
            try:
                plain = hpke_open(device, enc_key, ct, info)
            except Exception:
                plain = None
            if plain is not None:
                opened_count += 1
                if len(plain) == 32:
                    case.check(plain.hex() in file_k, f"opens with host-a's device key to {file_k.get(plain.hex(), 'an unknown key')}")
                    if file_k.get(plain.hex()) not in (g_kid, "K-other"):
                        case.fail(f"opens to another kid's K than {g_kid}")
                else:
                    case.check(True, f"opens to {len(plain)} bytes, not a key: open_failed")
                continue
            # Why it doesn't open, derived: another info, another key, or
            # the seal changed.
            why = []
            if info.hex() != info_hex:
                try:
                    hpke_open(device, enc_key, ct, unhex(info_hex))
                    why.append("sealed under another info (" + _key_dec(unhex(info_hex))[0].decode() + ")")
                except Exception:
                    pass
            for n, sec in device_secrets.items():
                try:
                    hpke_open(sec, enc_key, ct, unhex(info_hex))
                    why.append(f"sealed to {n}'s enc_key")
                except Exception:
                    pass
            if g_sh != sha256(enc([enc_key, ct])):
                why.append("the seal changed after signing")
            case.check(len(why) == 1, "doesn't open with host-a's device key: " + (", ".join(why) or "no reason found"))
    with report.case(file, "statements and grants: coverage") as case:
        case.check(signed >= 20, f"{signed} signatures checked")
        case.check(opened_count >= 8, f"{opened_count} seals opened")
    # The migration proof's fixed field: the stores it covers, as bits
    # (memory 1, skills with their history 2, vault with its history 4); then
    # the rows the report says are left (of repos the host can't name),
    # its own `remaining`, 0 to 2^53-1, which a custodian takes as given.
    MIGRATION_STORES = 1 | 2 | 4
    for r in data["migration_reports"]["reports"]:
        with report.case(file, f"migration report {r['name']}") as case:
            case.check(isinstance(r["remaining"], int) and not isinstance(r["remaining"], bool)
                       and 0 <= r["remaining"] <= 2 ** 53 - 1, "remaining is 0 to 2^53-1")
            data_ = enc(["atem-migration-complete-v2", r["account"], r["device_id"], r["kid"], unhex(r["state_hash"]), u64(MIGRATION_STORES), u64(r["remaining"])])
            case.equal(data_.hex(), r["proof_input_hex"], "proof_input")
            k = unhex(data["inputs"]["k"][r["kid"]]["secret"])
            derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"atem-migration-proof-v1").derive(k)
            case.equal(hmac.new(derived, data_, hashlib.sha256).hexdigest(), r["key_proof"], "HMAC(HKDF(K), proof_input)")
    reports = {r["name"]: r for r in data["migration_reports"]["reports"]}
    for i, c in enumerate(data["migration_reports"]["checks"]):
        with report.case(file, f"migration report check {i} ({c['report']})") as case:
            r = reports[c["report"]]
            k = unhex(data["inputs"]["k"][c["k_kid"]]["secret"])
            derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"atem-migration-proof-v1").derive(k)
            # The report as presented: its kid, hash and proof, with the
            # check's `remaining` (its own, or edited under the same proof).
            proof = hmac.new(derived, enc(["atem-migration-complete-v2", c["account"], c["device_id"], c["kid"], unhex(c["state_hash"]),
                                           u64(MIGRATION_STORES), u64(c["remaining"])]), hashlib.sha256).hexdigest()
            verified = r["kid"] == c["kid"] and r["state_hash"] == c["state_hash"] and hmac.compare_digest(proof, r["key_proof"])
            case.equal(verified, c["verified"], "the report answers the expected enabling and K proves it")


def verifier_ok(v):
    """A welcome's `verifier` as R9.2 and R9.8 write it: exactly version (1 to
    2^32 - 1) and actions (1-64 names of the grammar, sorted by bytes, each
    once); a name nobody knows is no refusal."""
    if not isinstance(v, dict) or sorted(v) != ["actions", "version"]:
        return False
    version, actions = v["version"], v["actions"]
    if not (isinstance(version, int) and not isinstance(version, bool) and 1 <= version < 2**32):
        return False
    if not isinstance(actions, list) or not 1 <= len(actions) <= 64:
        return False
    if not all(isinstance(a, str) and re.fullmatch(VERIFIER_ACTION, a) is not None for a in actions):
        return False
    names = [a.encode() for a in actions]
    return all(a < b for a, b in zip(names, names[1:]))


def check_delegated_wire(file, data, report, context):
    """Delegated host work's session-v1 shapes (R9.14): host_enc_key_get, its
    host_enc_key answer, host_enc_key_new and its pending answer (the routine
    rotation, agreed with Astation 2026-11-23, #120 comment 7089435308), and
    receipts with and without provenance; and the r9 welcome's optional
    verifier (R9.2, R9.8; Atem's proposal). Each case's verdict is recomputed
    here from the rules as R9.14, R9.8 and R9.2 write them, the valid
    answers' enc_sig is verified with host-a's host_key of log L over the
    enc() input built here, every exchange of host_enc_key_new gets the one
    pending key with its own request echoed, and the release's own verifier
    is R9.2's fourteen actions at version 3."""
    ID = r"[A-Za-z0-9._:-]{1,128}"

    def whole(case):
        text = case["raw"] if "raw" in case else json.dumps(case["message"])
        try:
            return json.loads(text, object_pairs_hook=_no_duplicates)
        except Exception:
            return None

    def session_data(message, keys):
        if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
            return None
        data_ = message["data"]
        if not isinstance(data_, dict) or (keys is not None and sorted(data_) != sorted(keys)):
            return None
        return data_

    def uuid4(v):
        return isinstance(v, str) and re.fullmatch(UUID_V4, v) is not None

    def b64u_len(v, n):
        try:
            return isinstance(v, str) and len(b64u_decode(v)) == n
        except Exception:
            return False

    def get_ok(case):
        data_ = session_data(whole(case), ["v", "op", "id"])
        return data_ is not None and data_["v"] == 1 and data_["op"] == "host_enc_key_get" and uuid4(data_["id"])

    def new_ok(case):
        data_ = session_data(whole(case), ["v", "op", "id", "request_id"])
        return (
            data_ is not None and data_["v"] == 1 and data_["op"] == "host_enc_key_new"
            and uuid4(data_["id"]) and uuid4(data_["request_id"])
        )

    def pending_ok(case):
        # A host_enc_key_new's answer: the get's answer and exactly
        # request_id (a UUID v4) and state "pending".
        message = whole(case)
        data_ = session_data(message, ["v", "op", "id", "re", "request_id", "state", "host_id", "host_trust_gen", "enc_key", "enc_sig"])
        if data_ is None or data_["state"] != "pending" or not uuid4(data_["request_id"]):
            return False
        rest = {k: v for k, v in data_.items() if k not in ("request_id", "state")}
        return key_ok({"message": {"type": "session", "data": rest}})

    def key_ok(case):
        data_ = session_data(whole(case), ["v", "op", "id", "re", "host_id", "host_trust_gen", "enc_key", "enc_sig"])
        if data_ is None:
            return False
        key = data_["enc_key"]
        gen = data_["host_trust_gen"]
        return (
            data_["v"] == 1 and data_["op"] == "host_enc_key" and uuid4(data_["id"]) and uuid4(data_["re"])
            and isinstance(data_["host_id"], str) and re.fullmatch(ID, data_["host_id"]) is not None
            and isinstance(gen, int) and not isinstance(gen, bool) and 1 <= gen < 2**53
            and isinstance(key, dict) and sorted(key) == ["alg", "pub"] and key["alg"] == "x25519"
            and b64u_len(key["pub"], 32) and b64u_len(data_["enc_sig"], 64)
        )

    def receipt_ok(case):
        data_ = session_data(whole(case), None)
        if data_ is None or data_.get("op") != "receipt" or not uuid4(data_.get("id")):
            return False
        has = [k in data_ for k in ("task_id", "sender")]
        if has == [False, False]:
            return True
        if has != [True, True] or data_.get("kind") != "prompt":
            return False
        sender = data_["sender"]
        return (
            isinstance(sender, str)
            and re.fullmatch(r"(member|service|browser|host):" + ID, sender) is not None
            and uuid4(data_["task_id"])
        )

    def nat(v):
        return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**53

    def welcome_ok(case):
        # R9.8's welcome as a client reads it: its fields (unknown ones
        # ignored), and `verifier` either absent or exactly as R9.2 says.
        data_ = session_data(whole(case), None)
        if data_ is None or data_.get("op") != "welcome" or data_.get("v") != 1:
            return False
        strings = ("id", "account_id", "atem_device_id", "runtime_gen", "controller_session", "attachment_gen", "principal", "channel_id")
        if not all(isinstance(data_.get(k), str) for k in strings) or "re" in data_ and not isinstance(data_["re"], str):
            return False
        if not all(nat(data_.get(k)) for k in ("host_trust_gen", "authorization_ms_left", "server_time", "revision")):
            return False
        head = data_.get("head")
        if (
            data_.get("client_kind") not in ("native", "service", "browser")
            or not isinstance(data_.get("permissions"), list) or not all(p in ("view", "control") for p in data_["permissions"])
            or not isinstance(data_.get("features"), list) or not all(isinstance(f, str) for f in data_["features"])
            or not isinstance(data_.get("pending_recovery"), list)
            # Head::from_json: exactly seq (from 1) and hash (64 lowercase hex).
            or not isinstance(head, dict) or sorted(head) != ["hash", "seq"]
            or not nat(head["seq"]) or head["seq"] < 1
            or not isinstance(head["hash"], str) or re.fullmatch(r"[0-9a-f]{64}", head["hash"]) is None
        ):
            return False
        if "display_name" in data_ and display_name_read(data_["display_name"]) is None:
            return False
        return "verifier" not in data_ or verifier_ok(data_["verifier"])

    with report.case(file, "verifier") as case:
        case.equal(
            data["verifier"],
            {"version": VERIFIER_VERSION, "actions": KNOWN_ACTIONS},
            f"this release's verifier: version {VERIFIER_VERSION}, the {len(KNOWN_ACTIONS)} actions it knows",
        )
        logged, verdicts = context["membership_log"], context["membership_verdicts"]
        accepted, others = set(), set()
        for v in logged["log"] + logged["others"]:
            took = verdicts.get(v["label"], ("invalid",))[0] in ("valid", "deferred")
            (accepted if took else others).add(v["entry"]["body"].get("action"))
        case.equal(sorted(accepted, key=str.encode), KNOWN_ACTIONS, "the actions of the entries it accepts in r9-vectors-membership-log")
        case.check(bool(others - set(KNOWN_ACTIONS)), f"an action it doesn't know there, held or refused ({', '.join(sorted(others - set(KNOWN_ACTIONS)))})")
        case.check(verifier_ok(data["verifier"]), "reported by the welcome's rules")
    with report.case(file, "welcome verifier") as case:
        valid = [c for c in data["welcome"] if c["valid"] and "message" in c]
        case.check(any("verifier" not in c["message"]["data"] for c in valid), "a welcome without verifier")
        case.check(any(c["message"]["data"].get("verifier") == data["verifier"] for c in valid), "a welcome with this release's")
        case.check(
            any(set(c["message"]["data"].get("verifier", {}).get("actions", [])) - set(KNOWN_ACTIONS) for c in valid),
            "a welcome naming an action this release doesn't know, read",
        )
    with report.case(file, "welcome display_name") as case:
        named = [c for c in data["welcome"] if "message" in c and "display_name" in c["message"]["data"]]
        case.check(any(c["valid"] and not c["message"]["data"]["display_name"].isascii() for c in named), "a welcome with a display name in another script, read")
        case.check(any(not c["valid"] for c in named), "a welcome with a malformed display name, refused")

    for section, rule, rules in (
        ("host_enc_key_get", get_ok, "R9.14's"),
        ("host_enc_key", key_ok, "R9.14's"),
        ("host_enc_key_new", new_ok, "R9.14's"),
        ("host_enc_key_pending", pending_ok, "R9.14's"),
        ("receipt", receipt_ok, "R9.14's"),
        ("welcome", welcome_ok, "R9.8's and R9.2's"),
    ):
        with report.case(file, section) as case:
            cases = data[section]
            case.check(any(c["valid"] for c in cases) and any(not c["valid"] for c in cases), "valid and refused cases")
            for c in cases:
                case.equal(rule(c), c["valid"], f"{c['name']}: {'valid' if c['valid'] else 'refused'} by {rules} rules")

    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
    replay = Replay([entries[label] for label in LOG_L])
    named = replay.hosts[("host-a", max(g for (h, g) in replay.hosts if h == "host-a"))]
    binding = data["host_enc_key_binding"]
    with report.case(file, "host_enc_key binding") as case:
        case.equal(binding["genesis_hash"], context["genesis_hash"].hex(), "log L's genesis")
        for c in data["host_enc_key"]:
            if not c["valid"]:
                continue
            d = c["message"]["data"]
            enc_pub = b64u_decode(d["enc_key"]["pub"])
            signing_input = enc(["atem-host-enc-key-v1", binding["account_id"], unhex(binding["genesis_hash"]), d["host_id"], u64(d["host_trust_gen"]), enc_pub])
            case.equal(signing_input.hex(), binding["enc_sig_input_hex"], f"{c['name']}: enc_sig input")
            case.check(verify(named["alg"], b64u_decode(named["pub"]), b64u_decode(d["enc_sig"]), signing_input), f"{c['name']}: enc_sig by host-a's host_key")
            same = [e for e in mlog["log"] + mlog["others"] if e["entry"]["body"].get("action") == "host_enc_key" and e["entry"]["body"]["enc_key"]["pub"] == d["enc_key"]["pub"]]
            case.check(any(e["entry"]["body"]["enc_sig"] == d["enc_sig"] for e in same), f"{c['name']}: the membership log's host_enc_key pair")

    pending_binding = data["host_enc_key_pending_binding"]

    def pending_binding_ok(case, name, d):
        enc_pub = b64u_decode(d["enc_key"]["pub"])
        signing_input = enc(["atem-host-enc-key-v1", binding["account_id"], unhex(binding["genesis_hash"]), d["host_id"], u64(d["host_trust_gen"]), enc_pub])
        case.equal(signing_input.hex(), pending_binding["enc_sig_input_hex"], f"{name}: enc_sig input")
        case.check(verify(named["alg"], b64u_decode(named["pub"]), b64u_decode(d["enc_sig"]), signing_input), f"{name}: enc_sig by host-a's host_key")
        # A key the log sets later (its second host-a key): pending until then.
        same = [e for e in mlog["log"] + mlog["others"] if e["entry"]["body"].get("action") == "host_enc_key" and e["entry"]["body"]["enc_key"]["pub"] == d["enc_key"]["pub"]]
        case.check(any(e["entry"]["body"]["enc_sig"] == d["enc_sig"] for e in same), f"{name}: a key the membership log's rotation sets")
        case.check(d["enc_key"]["pub"] != data["host_enc_key"][0]["message"]["data"]["enc_key"]["pub"], f"{name}: not the current key")

    with report.case(file, "host_enc_key_pending binding") as case:
        for c in data["host_enc_key_pending"]:
            if c["valid"]:
                pending_binding_ok(case, c["name"], c["message"]["data"])

    with report.case(file, "host_enc_key_new exchanges") as case:
        exchanges = data["host_enc_key_new_exchanges"]
        case.check(len(exchanges) >= 3, "two managers and a retry")
        requests = [x["request"]["data"] for x in exchanges]
        answers = [x["answer"]["data"] for x in exchanges]
        case.check(len({(r["id"]) for r in requests}) == len(requests), "each request its own id")
        case.check(len({r["request_id"] for r in requests}) < len(requests), "a retry: the same request_id under a fresh id")
        case.check(len({r["request_id"] for r in requests}) > 1, "another manager's own request_id")
        for x, r, a in zip(exchanges, requests, answers):
            name = x["name"]
            case.check(new_ok({"message": x["request"]}), f"{name}: the request reads")
            case.check(pending_ok({"message": x["answer"]}), f"{name}: the answer reads")
            case.equal((a["re"], a["request_id"]), (r["id"], r["request_id"]), f"{name}: its own request echoed")
            case.equal((a["enc_key"], a["enc_sig"]), (answers[0]["enc_key"], answers[0]["enc_sig"]), f"{name}: the one pending key")
            others = [o for o in requests if o is not r]
            case.check(all((a["re"], a["request_id"]) != (o["id"], o["request_id"]) for o in others), f"{name}: answers no other request")
            pending_binding_ok(case, name, a)


# ------------------------------------------------- r9-vectors-host-envelope

# Envelopes and results between hosts (delegated host-work II.4.2, II.4.4;
# host-work-v1 §11.5): the body's type -> (signing label, seal label).
MAIL_LABELS = {
    "atem-envelope": ("atem-envelope-v1", "atem-envelope-seal-v1"),
    "atem-result": ("atem-result-v1", "atem-result-seal-v1"),
}
MAIL_BODY_KEYS = sorted(
    [
        "type", "v", "account_id", "genesis_hash", "sender", "recipient", "id",
        "created_at", "expires_at", "signed_at_head", "sealed_hash",
    ]
)
# An envelope's body names its item too (designs/messages-and-tasks.md §4.1).
MAIL_ITEM_KEYS = ["kind", "group_id"]
MAX_PLAINTEXT_BYTES = 240 * 1024  # every plaintext between hosts
MAX_MAIL_OBJECT_BYTES = 512 * 1024  # one mailbox call (owner choice 13)
MAX_LIFETIME_MS = 24 * 3600 * 1000
MAX_CREATED_AHEAD_MS = 60_000
# The reasons a receiver's verdict names (II.4.2's checks,
# designs/messages-and-tasks.md §4.1's group rule, and why a receipt is
# only kept as data, designs/groups.md §6).
MAIL_REASONS = {
    "malformed", "wrong_kind", "pin_mismatch", "not_for_this_host", "recipient_generation_not_current",
    "enc_key_not_accepted", "unknown_sender", "removed_sender", "stale_sender_generation", "generation_ahead",
    "messaging_off", "sender_left_the_group", "signed_at_head_wrong_hash", "not_the_recipient", "bad_signature", "bad_times",
    "lifetime_too_long", "expired", "created_too_far_ahead", "sealed_hash_mismatch", "open_failed",
    "plaintext_null", "plaintext_too_large", "plaintext_malformed", "invalid_item",
    "does_not_answer_outbox_row",
    "result not delivered: no group with messaging holds both hosts", "result not delivered: sender removed",
}
UUID_V5 = r"[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
MAIL_HOST_ID = r"[A-Za-z0-9._:-]{1,128}"
HEX64 = r"[0-9a-f]{64}"


def uuid_v5(namespace, name):
    """RFC 9562 UUID version 5: SHA-1 of the namespace's 16 bytes and the
    name, its first 16 bytes with the version (5) and the variant (10) set,
    written lowercase with hyphens."""
    b = bytearray(hashlib.sha1(bytes.fromhex(namespace.replace("-", "")) + name).digest()[:16])
    b[6] = (b[6] & 0x0F) | 0x50
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


# RFC 9562's NAMESPACE_OID: a reply's result_id (host-work-v1 §11.5).
NAMESPACE_OID = "6ba7b812-9dad-11d1-80b4-00c04fd430c8"


def result_id_of(task_id):
    """host-work-v1 §11.5, "result_id": UUIDv5(NAMESPACE_OID, "result:" +
    task_id)."""
    return uuid_v5(NAMESPACE_OID, ("result:" + task_id).encode())


def is_uuid(text, version):
    pattern = UUID_V5 if version == 5 else r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    return isinstance(text, str) and re.fullmatch(pattern, text) is not None


def safe_int(n, low=0):
    return type(n) is int and low <= n <= 2**53 - 1


def mail_seal_info(body):
    """The seal's info: the label of the body's type and the fields that bind
    both hosts, the ids and the times (`signed_at_head` is only signed)."""
    seal_label = MAIL_LABELS[body["type"]][1]
    s, r = body["sender"], body["recipient"]
    return enc(
        [
            seal_label,
            body["account_id"],
            unhex(body["genesis_hash"]),
            s["host_id"],
            u64(s["host_trust_gen"]),
            r["host_id"],
            u64(r["host_trust_gen"]),
            r["enc_kid"],
            body["id"],
            u64(body["created_at"]),
            u64(body["expires_at"]),
        ]
    )


def mail_signing_input(body):
    return enc([MAIL_LABELS[body["type"]][0], jcs(body)])


def mail_wire_bytes(wire):
    """The object as one mailbox call carries it (compact JSON)."""
    return json.dumps(wire, separators=(",", ":"), ensure_ascii=False).encode()


def mail_evidence(wire):
    """SHA-256(enc([jcs(body), sig, enc, ct])), enc and ct empty when absent."""
    part = lambda k: b64u_decode(wire[k]) if k in wire else b""
    return sha256(enc([jcs(wire["body"]), b64u_decode(wire["sig"]), part("enc"), part("ct")])).hex()


def mail_well_formed(wire):
    """Check 1's strict reading of a mailbox object: exact fields in their
    grammar (an envelope's `kind` and `group_id` too), a sealed part of
    the right shape, a body within 4,096 bytes."""
    try:
        if sorted(wire) != ["body", "ct", "enc", "sig"]:
            return False
        body = wire["body"]
        if not isinstance(body, dict) or body.get("type") not in MAIL_LABELS:
            return False
        envelope = body["type"] == "atem-envelope"
        if sorted(body) != sorted(MAIL_BODY_KEYS + (MAIL_ITEM_KEYS if envelope else [])):
            return False
        if envelope and not (body["kind"] in ITEM_KINDS and is_uuid(body["group_id"], 4)):
            return False
        if body["v"] != 1 or type(body["v"]) is not int:
            return False
        if not (isinstance(body["account_id"], str) and 1 <= len(body["account_id"].encode()) <= 128):
            return False
        for key in ("genesis_hash", "sealed_hash"):
            if not (isinstance(body[key], str) and re.fullmatch(HEX64, body[key])):
                return False
        for host, extra in ((body["sender"], []), (body["recipient"], ["enc_kid"])):
            if not isinstance(host, dict) or sorted(host) != sorted(["host_id", "host_trust_gen"] + extra):
                return False
            if not (isinstance(host["host_id"], str) and re.fullmatch(MAIL_HOST_ID, host["host_id"])):
                return False
            if not safe_int(host["host_trust_gen"], 1):
                return False
        if not (isinstance(body["recipient"]["enc_kid"], str) and re.fullmatch(r"[0-9a-f]{16}", body["recipient"]["enc_kid"])):
            return False
        if not is_uuid(body["id"], 4) or not safe_int(body["created_at"]) or not safe_int(body["expires_at"]):
            return False
        head = body["signed_at_head"]
        if not isinstance(head, dict) or sorted(head) != ["hash", "seq"] or not safe_int(head["seq"], 1):
            return False
        if not (isinstance(head["hash"], str) and re.fullmatch(HEX64, head["hash"])):
            return False
        if len(jcs(body).encode()) > MAX_BODY_BYTES:
            return False
        return len(b64u_decode(wire["enc"])) == 32 and len(b64u_decode(wire["ct"])) >= 16
    except (ValueError, KeyError, TypeError, NotStrict):
        return False


def mail_times(body, now):
    """Check 5: the reason the body's times are refused, else None."""
    created, expires = body["created_at"], body["expires_at"]
    if expires <= created:
        return "bad_times"
    if expires - created > MAX_LIFETIME_MS:
        return "lifetime_too_long"
    if now >= expires:
        return "expired"
    if created > now + MAX_CREATED_AHEAD_MS:
        return "created_too_far_ahead"
    return None


def has_null(value):
    if value is None:
        return True
    if isinstance(value, list):
        return any(has_null(v) for v in value)
    if isinstance(value, dict):
        return any(has_null(v) for v in value.values())
    return False


def item_request_shape_ok(value):
    """An envelope's `request` (designs/messages-and-tasks.md §4.1): its
    exact fields, the ids and the target in their grammar. What its text and
    context may be is `item_request_ok`'s."""
    names = ["context", "kind", "target", "text", "workflow_id"]
    if sorted(value) != sorted(names + [k for k in ("from_session", "reply_to") if k in value]):
        return False
    target = value["target"]
    return (
        isinstance(target, dict) and set(target) <= {"repo", "session"}
        and ("repo" not in target or _repo_part(target["repo"]))
        and ("session" not in target or _session_id(target["session"]))
        and is_uuid(value["workflow_id"], 4)
        and ("from_session" not in value or _session_id(value["from_session"]))
        and ("reply_to" not in value or is_uuid(value["reply_to"], 4))
        and isinstance(value["text"], str)
        and _snapshots_shaped(value["context"])
    )


def item_request_ok(value, body):
    """Whether a request is an item of the body's kind a host may take: a
    task as work_enqueue takes one (`work_task_valid`), answering no
    message; a message's text and context as §1 has them."""
    if body["kind"] == "message":
        return content_ok(value["text"], value["context"])
    r, target = body["recipient"], value["target"]
    return "reply_to" not in value and work_task_valid({
        "task_id": body["id"], "workflow_id": value["workflow_id"],
        "target": dict(target, account_id=body["account_id"], atem_device_id=r["host_id"],
                       host_trust_gen=r["host_trust_gen"], group_id=body["group_id"]),
        "expires_at": body["expires_at"], "prompt": value["text"], "context": value["context"],
    })


def mail_plaintext(kind, plain):
    """Step 6's strict reading of a plaintext: (reason, value). At most
    240 KiB, strict I-JSON with no null, one of the shapes with exactly its
    fields, and nothing but its canonical form."""
    if len(plain) > MAX_PLAINTEXT_BYTES:
        return "plaintext_too_large", None
    try:
        text = plain.decode("utf-8")
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return "plaintext_malformed", None
    if has_null(value):
        return "plaintext_null", None
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        return "plaintext_malformed", None
    shape = sorted(value)
    k = value["kind"]
    if kind == "atem-envelope":
        ok = k == "request" and item_request_shape_ok(value) or k in ("cancel", "resume", "done") and shape == ["id", "kind"] and is_uuid(value["id"], 4)
    else:
        ok = receipt_why(text) is None
    if not ok or jcs(value) != text:
        return "plaintext_malformed", None
    return None, value


def mail_verdict(wire, call, hosts, receiver_keys, generated, receiver, now, outbox):
    """The receiver's verdict on a mailbox object (II.4.2 checks 1 to 6, and
    for a result II.4.4's), from the spec: (verdict, opened plaintext).
    `hosts` is the receiver's device list (a `DeviceList`): its hosts,
    current or removed, with the key of their newest add_host, the seq of
    each (host, generation)'s add_host, each entry's hash, and whether a
    live group with messaging holds two hosts (designs/groups.md §6).
    `receiver_keys` maps each kid it accepts to its secret; `generated` is
    every kid it made at its generation."""
    body = wire.get("body")
    envelope = call == "open_envelope"

    def refused(reason):
        return {"verdict": "refused", "reason": reason, "evidence": mail_evidence(wire)}, None

    def authenticated(reason):
        # The claim is the sender's whose newest add_host key verified the
        # copy: (host_id, that add_host's generation).
        return {
            "verdict": "refused_authenticated",
            "object_id": body["id"],
            "reason": reason,
            "sender": {"host_id": sid, "host_trust_gen": newest},
        }, None

    # 1. Strict parse and pin. A native member's object is another kind
    # (host-work-v1 §11.5 "Native envelopes"): never a host's.
    if isinstance(body, dict) and body.get("type") == "atem-native-envelope":
        return refused("wrong_kind")
    if not mail_well_formed(wire):
        return refused("malformed")
    if body["type"] != ("atem-envelope" if envelope else "atem-result"):
        return refused("wrong_kind")
    if (body["account_id"], body["genesis_hash"]) != (hosts.account_id, hosts.genesis_hash):
        return refused("pin_mismatch")
    # 2. The recipient: this host, its current generation, a key it accepts.
    recipient = body["recipient"]
    if recipient["host_id"] != receiver["host_id"]:
        return refused("not_for_this_host")
    if recipient["host_trust_gen"] != receiver["host_trust_gen"]:
        return refused("recipient_generation_not_current")
    # The key part waits when the head is beyond this host's and the key is
    # one it made: its own new host_enc_key may be in the entries it lacks.
    head = body["signed_at_head"]
    ahead = head["seq"] > hosts.head[0]
    secret = receiver_keys.get(recipient["enc_kid"])
    if secret is None and not ahead:
        return refused("enc_key_not_accepted")
    # 3. The sender (a result's: only the host the outbox row went to).
    sender = body["sender"]
    sid, sgen = sender["host_id"], sender["host_trust_gen"]
    if outbox is not None and (sid, sgen) != (outbox["recipient"]["host_id"], outbox["recipient"]["host_trust_gen"]):
        return refused("not_the_recipient")
    signing_input = mail_signing_input(body)
    sig = b64u_decode(wire["sig"])

    def wait(key):
        # Beyond this head: the body's times first, then (a pair this list
        # holds has one key forever) the copy, signed and intact, then pending.
        reason = mail_times(body, now)
        if reason:
            return refused(reason)
        # Verified means signed and intact: a variant of the sender's
        # object can't take a waiting slot either.
        if key is not None and not verify("ed25519", key, sig, signing_input):
            return refused("bad_signature")
        if key is not None and sha256(enc([b64u_decode(wire["enc"]), b64u_decode(wire["ct"])])).hex() != body["sealed_hash"]:
            return refused("sealed_hash_mismatch")
        # Every host_enc_key entry for this host carries its own enc_sig, so
        # a key it never made can never become one it accepts: no wait.
        if secret is None and recipient["enc_kid"] not in generated:
            return refused("enc_key_not_accepted")
        return {"verdict": "pending", "host_id": sid, "host_trust_gen": sgen}, None

    known = hosts.hosts.get(sid)
    if known is None:
        return wait(None) if ahead else refused("unknown_sender")
    removed, newest, key = known["removed"], known["gen"], b64u_decode(known["key"]["pub"])
    if sgen < newest:
        return refused("stale_sender_generation")
    generation_ahead = sgen > newest
    # The sender may message this host at this list's head: an envelope under
    # the group it names (designs/messages-and-tasks.md §4.1). A result of
    # one that may not is kept as data, not refused.
    may_message = not removed and bool(hosts.messaging_groups(sid, receiver["host_id"]))
    if not ahead:
        if removed and (envelope or generation_ahead):
            return refused("removed_sender")
        if generation_ahead:
            return refused("generation_ahead")
        added = hosts.add_hosts.get((sid, sgen))
        if added is None or added > head["seq"]:
            return refused("generation_ahead")
        if hosts.hashes.get(head["seq"]) != head["hash"]:
            return refused("signed_at_head_wrong_hash")
    if ahead:
        # A removed host's generation never returns (add_host generations
        # strictly rise): its envelope at that generation is refused at any
        # head, after the body's times. Its result waits, to be kept as data.
        if removed and envelope and not generation_ahead:
            return refused(mail_times(body, now) or "removed_sender")
        return wait(None if generation_ahead else key)
    if secret is None:
        return refused("enc_key_not_accepted")
    # 4. The signature, with the key of the sender's newest add_host, and the
    # sealed part it names: a copy whose enc and ct the signed sealed_hash
    # doesn't name isn't the sender's, so it is refused unauthenticated.
    if not verify("ed25519", key, sig, signing_input):
        return refused("bad_signature")
    enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
    if sha256(enc([enc_bytes, ct])).hex() != body["sealed_hash"]:
        return refused("sealed_hash_mismatch")
    # 5. The times (the copy is the sender's, intact, now).
    reason = mail_times(body, now)
    if reason:
        return authenticated(reason)
    # The group the envelope names (designs/messages-and-tasks.md §4.1),
    # said to the sender by a receipt: so judged once the copy is its own.
    if envelope:
        why = hosts.group_refusal(body["group_id"], sid, receiver["host_id"])
        if why:
            return authenticated(why)
    # 6. The open, the plaintext.
    try:
        plain = hpke_open(secret, enc_bytes, ct, mail_seal_info(body))
    except Exception:
        return authenticated("open_failed")
    reason, value = mail_plaintext(body["type"], plain)
    if reason:
        return authenticated(reason)
    principal = "host:" + sid
    if envelope:
        if value["kind"] == "request" and not item_request_ok(value, body):
            return authenticated("invalid_item")
        return {"verdict": "open", "sender": principal}, plain
    if value["id"] != outbox["item_id"]:
        return authenticated("does_not_answer_outbox_row")
    if may_message:
        return {"verdict": "accepted", "sender": principal}, plain
    detail = "sender removed" if removed else "no group with messaging holds both hosts"
    return {"verdict": "not_delivered", "sender": principal, "reason": f"result not delivered: {detail}"}, plain


def check_host_envelope(file, data, report, context):
    """Envelopes and results between hosts (delegated host-work II.4.2,
    II.4.4; host-work-v1 §11.5). The entries: hashed, signed by dev-mac,
    and valid on log L and their chain by the verifier written above. Each
    object: its body's jcs
    and size, the signing input, the signature (by the test key it names, by
    nobody over a body changed after signing), `info` from the body's fields,
    `sealed_hash`, the open with the recipient key, the plaintext and its
    bounds, the seal again from ikmE to the same enc and ct, and the object's
    size on the wire. Each check: the verdict and reason (and an
    authenticated refusal's sender) recomputed from the bytes, the device
    list (L + chain) and the receiver (the keys it accepts and every key it
    made), written here from the spec, and the plaintext an open gives."""
    keys = context["keys"]
    mlog = context["membership_log"]
    log_l = mlog["log"]
    account_id, genesis = data["account_id"], data["genesis_hash"]
    entries = {v["label"]: v for v in data["entries"]}
    objects = {v["label"]: v for v in data["objects"]}

    with report.case(file, "account") as case:
        case.equal((account_id, genesis), (mlog["account_id"], mlog["genesis_hash"]), "log L's account and genesis")
        case.check(len(entries) == len(data["entries"]) and len(objects) == len(data["objects"]), "labels used once")

    lists = {}

    def list_after(labels):
        """The receiver's device list: log L and the entries `labels`."""
        labels = tuple(labels)
        if labels not in lists:
            lists[labels] = device_list([v["entry"] for v in log_l] + [entries[label]["entry"] for label in labels])
        return lists[labels]

    for vector in data["entries"]:
        with report.case(file, vector["label"]) as case:
            body = vector["entry"]["body"]
            case.equal(sha256(enc(["atem-membership-hash-v1", jcs(body)])).hex(), vector["entry_hash"], "entry_hash")
            verdict = entry_verdict(list_after(vector["chain"]), vector["entry"])[0]
            case.equal(verdict, ("valid",), f"valid on L + [{', '.join(vector['chain'])}]")
            case.equal(body["signer"], "dev-mac", "signed by dev-mac")
            if body["action"] == "add_host":
                host = body["host"]
                name = host_key_name(host["host_id"], host["host_trust_gen"])
                case.equal(b64u_decode(host["host_key"]["pub"]), keys.public(name, "host_key"), f"the host key {name}")
            if body["action"] == "host_enc_key":
                enc_pub = b64u_decode(body["enc_key"]["pub"])
                case.check(keys.name_of(enc_pub) is not None, f"enc_key is a test key ({keys.name_of(enc_pub)})")

    plaintexts = {}
    for vector in data["objects"]:
        label = vector["label"]
        with report.case(file, label) as case:
            wire = vector["object"]
            body = wire["body"]
            text = jcs(body)
            case.equal(text, vector["jcs"], "jcs")
            case.check(len(text.encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            case.equal(vector["kind"], {"atem-envelope": "envelope", "atem-result": "result"}[body["type"]], "kind")
            signing_input = mail_signing_input(body)
            case.equal(signing_input.hex(), vector["signing_input_hex"], "signing input")
            size = len(mail_wire_bytes(wire))
            case.check(size <= MAX_MAIL_OBJECT_BYTES, f"{size} bytes on the wire, within a 512 KiB mailbox call")
            sig = b64u_decode(wire["sig"])
            if "signed_with" in vector:
                case.check(verify("ed25519", keys.public(vector["signed_with"], "host_key"), sig, signing_input), f"ed25519 signature by {vector['signed_with']}")
            if "edited_from" in vector:
                source = objects[vector["edited_from"]]
                case.equal(wire["sig"], source["object"]["sig"], f"{source['label']}'s signature")
                signer = keys.public(source["signed_with"], "host_key")
                if body != source["object"]["body"]:
                    case.check(not verify("ed25519", signer, sig, signing_input), "it signs another body")
                else:
                    case.check(wire.get("ct") != source["object"].get("ct"), "the sealed part changed after signing")
            if "sealed_from" in vector:
                source = objects[vector["sealed_from"]]["object"]
                case.equal((wire["enc"], wire["ct"]), (source["enc"], source["ct"]), f"{vector['sealed_from']}'s sealed part")
            sealed = vector.get("sealed")
            if sealed is None:
                continue
            to = sealed["to"]
            case.equal(enc_kid(keys.public(to, "enc")), body["recipient"]["enc_kid"], f"enc_kid of {to}")
            info = mail_seal_info(body)
            case.equal(info.hex(), sealed["info_hex"], "seal info from the body's fields")
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            sealed_hash = sha256(enc([enc_bytes, ct])).hex()
            case.equal((sealed_hash, sealed_hash), (sealed["sealed_hash"], body["sealed_hash"]), "sealed_hash = SHA-256(enc([enc, ct]))")
            ikm = sha256(enc(["atem-r9-test-ikm", sealed["ikm_label"]]))
            case.equal(ikm.hex(), sealed["ikmE_hex"], "ikmE from its label")
            plain = hpke_open(unhex(keys.keys[to]["enc"]["secret_hex"]), enc_bytes, ct, info)
            if "plaintext" in sealed:
                case.equal(plain.decode(), sealed["plaintext"], f"opens for {to} (RFC 9180, ChaCha20-Poly1305)")
            else:
                case.equal((len(plain), sha256(plain).hex()), (sealed["plaintext_bytes"], sealed["plaintext_sha256"]), f"opens for {to}: its length and SHA-256")
            case.equal(hpke_seal(keys.public(to, "enc"), info, plain, ikm), (enc_bytes, ct), "sealed again from ikmE: the same enc and ct")
            plaintexts[label] = plain
            at_bound = {"request_max": 0, "request_over": 1}
            if label in at_bound:
                case.equal(len(plain), MAX_PLAINTEXT_BYTES + at_bound[label], "the plaintext at the bound")
            if vector["built"]:
                reason, _ = mail_plaintext(body["type"], plain)
                case.equal(reason, None, "a builder's plaintext: strict, canonical, within its bound")

    verdicts = []
    for check in data["checks"]:
        with report.case(file, f"check {check['label']}") as case:
            hosts = list_after(check["chain"])
            receiver = check["receiver"]
            receiver_keys = {enc_kid(keys.public(name, "enc")): unhex(keys.keys[name]["enc"]["secret_hex"]) for name in receiver["keys"]}
            generated = {enc_kid(keys.public(name, "enc")) for name in receiver["generated"]}
            wire = objects[check["object"]]["object"]
            got, plain = mail_verdict(wire, check["call"], hosts, receiver_keys, generated, receiver, check["now"], check.get("outbox"))
            verdicts.append((check, got))
            case.equal(got, check["expect"], f"{check['call']} on L + {len(check['chain'])}: {got['verdict']} {got.get('reason', '')}")
            if plain is not None:
                case.equal(plain, plaintexts.get(check["object"]), "the plaintext the object sealed")
    with report.case(file, "coverage") as case:
        reasons = {got.get("reason") for _, got in verdicts} - {None}
        case.equal(
            {got["verdict"] for _, got in verdicts},
            {"open", "pending", "refused", "refused_authenticated", "accepted", "not_delivered"},
            "every verdict",
        )
        case.equal(reasons, MAIL_REASONS, f"each of the {len(MAIL_REASONS)} reasons derived")
    with report.case(file, "receipt forms") as case:
        read = [
            json.loads(v["sealed"]["plaintext"]) for v in data["objects"]
            if v["kind"] == "result" and "plaintext" in v.get("sealed", {}) and receipt_why(v["sealed"]["plaintext"]) is None
        ]
        case.equal({r["status"] for r in read}, {"delivered", "paused", "completed", "cancelled"}, "a wait, a turn over, an answer, an end")
        case.check(any("answer" in r for r in read), "an answer read")
        case.check(any("reason" in r and item_reason(r["status"], r["reason"]) == {"name": "unknown"} for r in read), "a reason the reader doesn't know read")
    with report.case(file, "result_id") as case:
        # host-work-v1 §11.5's examples of the derivation.
        case.equal(
            [result_id_of("22222222-2222-4222-8222-222222222222"), result_id_of("80160896-4fcd-5e6e-adac-98bac5497321")],
            ["005c9723-949b-57f6-bfb1-db9b896dcfed", "996a448a-cf99-5e86-aa67-7f9a582a7eaa"],
            "UUIDv5(NAMESPACE_OID, \"result:\" + task_id), the contract's examples",
        )


# ------------------------------------------------ r9-vectors-native-envelope

# A native member's sealed object for a host's native mailbox
# (designs/offline-tasks.md §1, agreed with Astation, #120 7689760742;
# host-work-v1 §11.5 "Native envelopes"): its labels, written from the spec.
NATIVE_TYPE = "atem-native-envelope"
NATIVE_SIGN_LABEL = "atem-native-envelope-v1"
NATIVE_SEAL_LABEL = "atem-native-envelope-seal-v1"
MAX_NATIVE_PLAINTEXT_BYTES = 240 * 1024  # §1.7: every plaintext, whatever the kind
MAX_NATIVE_PAD_BYTES = 4096  # a task's pad (review of row 2, Atem's proposal)
MAX_TASK_PROMPT_BYTES = 17 * 1024  # host-work-v1 §4
MAX_FRAMED_PROMPT_BYTES = 32_768  # a task's framed prompt (session/framing)
# The checker reads a task's framed size only within these: well inside the
# bound whatever its framing adds (its lines' marks, the blocks' headers).
FRAMED_SAFE_RAW_BYTES = 8 * 1024
FRAMED_SAFE_LINES = 256


class NotDerivable(Exception):
    """A case this checker can't derive (a task near the framed bound)."""


def native_seal_info(body):
    """§1.4: ten fields, the sender a device (no generation)."""
    r = body["recipient"]
    return enc(
        [
            NATIVE_SEAL_LABEL,
            body["account_id"],
            unhex(body["genesis_hash"]),
            body["sender"]["device_id"],
            r["host_id"],
            u64(r["host_trust_gen"]),
            r["enc_kid"],
            body["id"],
            u64(body["created_at"]),
            u64(body["expires_at"]),
        ]
    )


def native_signing_input(body):
    return enc([NATIVE_SIGN_LABEL, jcs(body)])


def native_well_formed(wire):
    """Check 1's strict reading (§1.2): exactly the body's fields in their
    grammar, the sender {device_id} in the device list's id grammar, a sealed
    part of the right shape, the body within 4,096 bytes."""
    try:
        if sorted(wire) != ["body", "ct", "enc", "sig"]:
            return False
        body = wire["body"]
        if not isinstance(body, dict) or sorted(body) != MAIL_BODY_KEYS:
            return False
        if body["type"] != NATIVE_TYPE or type(body["v"]) is not int or body["v"] != 1:
            return False
        if not (isinstance(body["account_id"], str) and 1 <= len(body["account_id"].encode()) <= 128):
            return False
        for key in ("genesis_hash", "sealed_hash"):
            if not (isinstance(body[key], str) and re.fullmatch(HEX64, body[key])):
                return False
        sender, r = body["sender"], body["recipient"]
        if not (isinstance(sender, dict) and sorted(sender) == ["device_id"]):
            return False
        if not (isinstance(sender["device_id"], str) and re.fullmatch(MAIL_HOST_ID, sender["device_id"])):
            return False
        if not (isinstance(r, dict) and sorted(r) == ["enc_kid", "host_id", "host_trust_gen"]):
            return False
        if not (isinstance(r["host_id"], str) and re.fullmatch(MAIL_HOST_ID, r["host_id"]) and safe_int(r["host_trust_gen"], 1)):
            return False
        if not (isinstance(r["enc_kid"], str) and re.fullmatch(r"[0-9a-f]{16}", r["enc_kid"])):
            return False
        if not is_uuid(body["id"], 4) or not safe_int(body["created_at"]) or not safe_int(body["expires_at"]):
            return False
        head = body["signed_at_head"]
        if not isinstance(head, dict) or sorted(head) != ["hash", "seq"] or not safe_int(head["seq"], 1):
            return False
        if not (isinstance(head["hash"], str) and re.fullmatch(HEX64, head["hash"])):
            return False
        if len(jcs(body).encode()) > MAX_BODY_BYTES:
            return False
        return len(b64u_decode(wire["enc"])) == 32 and len(b64u_decode(wire["ct"])) >= 16
    except (ValueError, KeyError, TypeError, NotStrict):
        return False


def _text(v):
    return isinstance(v, str)


def work_task_shape_ok(t):
    """A WorkTask as work_enqueue's reader takes its shape (host-work-v1
    §4): exactly its fields (attachments and a mark only when there is one),
    each of its type, its target one session or a group. What makes it one
    work_enqueue takes is work_task_valid's."""
    if not isinstance(t, dict):
        return False
    base = ["context", "expires_at", "prompt", "target", "task_id", "workflow_id"]
    if sorted(t) != sorted(base + [k for k in ("attachments", "mark") if k in t]):
        return False
    if item_target_why(t["target"]) is not None or not safe_int(t["expires_at"]):
        return False
    if not all(_text(t[k]) for k in ("task_id", "workflow_id", "prompt")):
        return False
    snapshot = lambda s: (
        isinstance(s, dict)
        and sorted(s) == ["digest", "id", "kind", "text", "version"]
        and s["kind"] in ("memory", "vault", "result")
        and all(_text(s[k]) for k in ("digest", "id", "text"))
        and safe_int(s["version"])
    )
    if not (isinstance(t["context"], list) and all(snapshot(s) for s in t["context"])):
        return False
    attachment = lambda x: (
        isinstance(x, dict)
        and sorted(x) == ["attachment_id", "digest", "media_type", "size"]
        and all(_text(x[k]) for k in ("attachment_id", "digest", "media_type"))
        and safe_int(x["size"])
    )
    annotation = lambda x: (
        isinstance(x, dict)
        and sorted(x) == ["text", "tool", "x", "y"]
        and _text(x["text"]) and _text(x["tool"]) and safe_int(x["x"]) and safe_int(x["y"])
    )
    if "mark" in t:
        m = t["mark"]
        if not (
            isinstance(m, dict)
            and sorted(m) == ["annotations", "mark_id", "screenshot", "title", "url"]
            and all(_text(m[k]) for k in ("mark_id", "title", "url"))
            and attachment(m["screenshot"])
            and isinstance(m["annotations"], list) and all(annotation(x) for x in m["annotations"])
        ):
            return False
    a = t.get("attachments", [{}])
    # An empty list isn't the canonical form (omitted).
    return "attachments" not in t or isinstance(a, list) and len(a) >= 1 and all(attachment(x) for x in a)


def _clean(text):
    """No control character but newline and tab."""
    return not any(unicodedata.category(c) == "Cc" and c not in "\n\t" for c in text)


def work_task_valid(t):
    """A WorkTask work_enqueue takes (host-work-v1 §4), without a mark or
    attachments, its target already the request's host and read: a prompt
    with something besides White_Space, UUID v4 task and workflow ids,
    a prompt of at most 17 KiB without NUL or another control character but
    newline and tab, at most 8 memory or vault snapshots with a clean text,
    and a framed prompt within 32,768 bytes."""
    prompt = t["prompt"]
    if all(c in WHITE_SPACE for c in prompt):
        return False
    if not (is_uuid(t["task_id"], 4) and is_uuid(t["workflow_id"], 4)):
        return False
    if len(prompt.encode()) > MAX_TASK_PROMPT_BYTES or "\0" in prompt or not _clean(prompt):
        return False
    context = t["context"]
    if len(context) > 8 or not all(task_snapshot_ok(s) and _clean(s["text"]) for s in context):
        return False
    return framed_ok(prompt, context)


def framed_ok(text, context):
    """Whether a text and its snapshots render to a prompt within 32,768
    bytes, where the raw sizes alone decide it."""
    raw = len(text.encode()) + sum(len(s["text"].encode()) for s in context)
    if raw > MAX_FRAMED_PROMPT_BYTES:
        return False
    lines = text.count("\n") + sum(s["text"].count("\n") for s in context) + 1 + len(context)
    if raw > FRAMED_SAFE_RAW_BYTES or lines > FRAMED_SAFE_LINES:
        raise NotDerivable("an item near the framed bound: the framing vectors' checker decides it")
    return True


def native_plaintext(plain):
    """§1.8 step 6's strict reading: (reason, value). At most 240 KiB, strict
    I-JSON, no null, one of the three kinds with exactly its fields (an
    interrupt's rollback exactly {task_id}, a UUID v4 other than the task's;
    a task's optional pad, spaces
    (U+0020) only, at most 4,096 bytes, read and dropped: reviews of rows 1
    to 3, Atem's proposal), and nothing but its canonical form. `delete` is
    no kind (owner decision 2026-12-15). The value has no pad."""
    if len(plain) > MAX_NATIVE_PLAINTEXT_BYTES:
        return "plaintext_too_large", None
    try:
        text = plain.decode("utf-8")
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return "plaintext_malformed", None
    if has_null(value):
        return "plaintext_null", None
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        return "plaintext_malformed", None
    shape, k = sorted(value), value["kind"]
    v4 = lambda key: is_uuid(value.get(key), 4)
    pad = value.get("pad") if k == "task" else None
    if k == "task":
        ok = (
            shape == sorted(["host", "kind", "task"] + (["pad"] if "pad" in value else []))
            and (pad is None or (isinstance(pad, str) and len(pad.encode()) <= MAX_NATIVE_PAD_BYTES and set(pad) <= {" "}))
            and host_target_ok(value["host"])
            and work_task_shape_ok(value["task"])
            # A task's ids are in the grammar (security review M1).
            and is_uuid(value["task"]["task_id"], 4)
            and is_uuid(value["task"]["workflow_id"], 4)
        )
    elif k == "cancel":
        ok = shape == ["kind", "task_id"] and v4("task_id")
    elif k == "interrupt" and "rollback" in value:
        rollback = value["rollback"]
        ok = (
            shape == ["kind", "rollback", "task_id"]
            and v4("task_id")
            and isinstance(rollback, dict)
            and sorted(rollback) == ["task_id"]
            and is_uuid(rollback["task_id"], 4)
            and rollback["task_id"] != value["task_id"]
        )
    elif k == "interrupt":
        ok = shape == ["kind", "task_id"] and v4("task_id")
    else:
        ok = False
    if not ok or jcs(value) != text:
        return "plaintext_malformed", None
    value.pop("pad", None)
    return None, value


def native_object_bytes(body, plaintext_len):
    """A native object's size as a put carries it (its compact JSON): the
    body (its sealed_hash 64 hex), a 64-byte sig, the 32-byte enc and the
    ct of the plaintext and its 16-byte tag, base64url without padding."""
    b64 = lambda n: (4 * n + 2) // 3
    compact = len(json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode())
    return len('{"body":,"sig":"","enc":"","ct":""}') + compact + b64(64) + b64(32) + b64(plaintext_len + 16)


def native_says(value, body):
    """§1.5, step 6 after the strict reading: the body's id is no id the
    plaintext names (a task's own and its workflow's, a stop's, a
    rollback's: an object id is fresh, security review M2 and the review of
    row 2), a task's host and target are the body's
    account and recipient and its expires_at the body's (else
    plaintext_mismatch); no attachments and no mark (attachments_not_allowed); a
    WorkTask work_enqueue takes (invalid_task). None when it passes."""
    named = value["task"]["task_id"] if value["kind"] == "task" else value["task_id"]
    rollback = value.get("rollback", {}).get("task_id")
    workflow = value["task"]["workflow_id"] if value["kind"] == "task" else None
    if body["id"] in (named, rollback, workflow):
        return "plaintext_mismatch"
    if value["kind"] != "task":
        return None
    host, task, r = value["host"], value["task"], body["recipient"]
    ours = {"account_id": body["account_id"], "atem_device_id": r["host_id"], "host_trust_gen": r["host_trust_gen"]}
    target = task["target"]
    named = {k: target[k] for k in ("account_id", "atem_device_id", "host_trust_gen")}
    if host != ours or named != host or task["expires_at"] != body["expires_at"]:
        return "plaintext_mismatch"
    if "attachments" in task or "mark" in task:
        return "attachments_not_allowed"
    if not work_task_valid(task):
        return "invalid_task"
    return None


class NativeList:
    """What a receiver's device list says about members and hosts, replayed
    from its entries (log L and a chain): each member's kind, key, status
    (active, removed, pending, cancelled), whether it holds control now, the
    seq of the entry that named it and of where its roles took effect (a
    recovery_add's at its approval), its native role changes; the hosts and
    their current host_enc_key; each entry's hash."""

    def __init__(self, account_id, genesis_hash, vectors, wait_ended=False):
        self.account_id, self.genesis_hash = account_id, genesis_hash
        self.members, self.recoveries, self.hosts, self.enc_keys, self.hashes = {}, {}, {}, {}, {}
        self.head = 0
        for vector in vectors:
            body = vector["entry"]["body"]
            seq, action = body["seq"], body["action"]
            self.head = seq
            self.hashes[seq] = vector["entry_hash"]
            if action in ("genesis", "add", "recovery_add"):
                m = body["member"]
                native = m["kind"] == "native"
                recovery = action == "recovery_add"
                self.members[m["device_id"]] = {
                    "native": native,
                    "alg": m["auth_key"]["alg"],
                    "pub": b64u_decode(m["auth_key"]["pub"]),
                    "status": "pending" if recovery else "active",
                    "control": native and "control" in m["roles"],
                    "named": seq,
                    "entered": None if recovery else seq,
                    "entered_control": native and "control" in m["roles"],
                    "changes": [],
                }
                if recovery:
                    self.recoveries[vector["entry_hash"]] = m["device_id"]
            elif action == "remove":
                self.members[body["device_id"]]["status"] = "removed"
            elif action == "set_roles" and "roles" in body:
                m = self.members[body["device_id"]]
                m["control"] = "control" in body["roles"]
                m["changes"].append((seq, m["control"]))
            elif action == "recovery_approve":
                m = self.members[self.recoveries[body["target"]]]
                m["status"], m["entered"] = "active", seq
            elif action == "recovery_veto":
                self.members[self.recoveries[body["target"]]]["status"] = "cancelled"
            elif action == "add_host":
                host = body["host"]
                self.hosts[host["host_id"]] = {"gen": host["host_trust_gen"], "removed": False}
                self.enc_keys.pop(host["host_id"], None)
            elif action == "remove_host":
                self.hosts[body["host_id"]]["removed"] = True
                self.enc_keys.pop(body["host_id"], None)
            elif action == "host_enc_key":
                self.enc_keys[body["host_id"]] = (b64u_decode(body["enc_key"]["pub"]), body["host_trust_gen"])
        if wait_ended:
            # The host clock moved past every pending recovery's 24 h wait:
            # each takes effect at this list's head (security review L2).
            for m in self.members.values():
                if m["status"] == "pending":
                    m["status"], m["entered"] = "active", self.head


def native_verdict(wire, lst, receiver, receiver_keys, generated, now):
    """The receiver's verdict on a native envelope (§1.8, checks 1 to 6),
    from the spec: (verdict, plaintext an open or a read refusal gives)."""
    body = wire.get("body")

    def refused(reason):
        return {"verdict": "refused", "reason": reason, "evidence": mail_evidence(wire)}, None

    def authenticated(reason, task=None):
        v = {"verdict": "refused_authenticated", "object_id": body["id"], "reason": reason,
             "device_id": body["sender"]["device_id"]}
        if task is not None:
            # What a closed record needs: the ids read and the body's
            # expiry, never the task that failed (review of row 2, L3).
            v["closed"] = {"task_id": task["task_id"], "workflow_id": task["workflow_id"], "expires_at": body["expires_at"]}
        return v, None

    # 1. A host's object is another kind; then the strict reading and pin.
    if isinstance(body, dict) and body.get("type") in MAIL_LABELS:
        return refused("wrong_kind")
    if not native_well_formed(wire):
        return refused("malformed")
    if (body["account_id"], body["genesis_hash"]) != (lst.account_id, lst.genesis_hash):
        return refused("pin_mismatch")
    # 2. The recipient: this host, its generation, a key it accepts (beyond
    # this head, one it made may come).
    r = body["recipient"]
    if r["host_id"] != receiver["host_id"]:
        return refused("not_for_this_host")
    if r["host_trust_gen"] != receiver["host_trust_gen"]:
        return refused("recipient_generation_not_current")
    head = body["signed_at_head"]
    ahead = head["seq"] > lst.head
    secret = receiver_keys.get(r["enc_kid"])
    if secret is None and not ahead:
        return refused("enc_key_not_accepted")
    may_wait_for_key = secret is not None or r["enc_kid"] in generated
    # 3. The sender: its one key when the list holds it (an add's or an
    # approved recovery_add's); a service or a removed member settled at
    # any head.
    device = body["sender"]["device_id"]
    m = lst.members.get(device)
    settled = None
    if m is not None and not m["native"]:
        settled = "not_a_native"
    elif m is not None and m["status"] == "removed":
        settled = "removed_sender"
    elif m is not None and m["status"] == "cancelled":
        # A cancelled recovery_add is final (security review L3).
        settled = "sender_not_active"
    held = m if m is not None and m["entered"] is not None else None
    sig = b64u_decode(wire["sig"])
    signing_input = native_signing_input(body)
    enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
    intact = sha256(enc([enc_bytes, ct])).hex() == body["sealed_hash"]
    if ahead:
        if settled:
            return refused(mail_times(body, now) or settled)
        reason = mail_times(body, now)
        if reason:
            return refused(reason)
        if held is not None and not verify(held["alg"], held["pub"], sig, signing_input):
            return refused("bad_signature")
        if held is not None and not intact:
            return refused("sealed_hash_mismatch")
        if not may_wait_for_key:
            return refused("enc_key_not_accepted")
        return {"verdict": "pending", "device_id": device}, None
    if m is None:
        return refused("unknown_sender")
    if settled:
        return refused(settled)
    if m["status"] != "active" or held is None:
        return refused("sender_not_active")
    if m["named"] > head["seq"]:
        return refused("signed_at_head_before_member")
    if lst.hashes.get(head["seq"]) != head["hash"]:
        return refused("signed_at_head_wrong_hash")
    # 4. The signature with the member's key, and the sealed part it names.
    if not verify(m["alg"], m["pub"], sig, signing_input):
        return refused("bad_signature")
    if not intact:
        return refused("sealed_hash_mismatch")
    # 5. The times (authenticated from here on).
    reason = mail_times(body, now)
    if reason:
        return authenticated(reason)
    # 6. The open, the strict reading, then what the plaintext says. A
    # sealed part whose plaintext would be over the bound (ct less its tag)
    # isn't opened.
    if len(ct) - 16 > MAX_NATIVE_PLAINTEXT_BYTES:
        return authenticated("plaintext_too_large")
    try:
        plain = hpke_open(secret, enc_bytes, ct, native_seal_info(body))
    except Exception:
        return authenticated("open_failed")
    reason, value = native_plaintext(plain)
    if reason:
        return authenticated(reason)
    reason = native_says(value, body)
    if reason:
        # A plaintext that contradicts its body is kept by no one (M1).
        return authenticated(reason, None if reason == "plaintext_mismatch" else value["task"])
    # The plaintext read: a task's pad dropped.
    return {"verdict": "open", "sender": "member:" + device}, jcs(value).encode()


def native_standing_of(lst, device, signed_seq):
    """§3.3 step 2: an active native holding control at the head and at every
    head since signed_seq; a recovery_add's member from its approval."""
    if signed_seq > lst.head:
        return "signed_at_head_ahead"
    m = lst.members.get(device)
    if m is None:
        return "unknown_sender"
    if not m["native"]:
        return "not_a_native"
    if m["status"] == "removed":
        return "removed_sender"
    if m["status"] != "active" or m["entered"] is None:
        return "sender_not_active"
    if m["entered"] > signed_seq:
        return "signed_at_head_before_member"
    if not m["control"]:
        return "no_control"
    control = m["entered_control"]
    for seq, holds in m["changes"]:
        if seq <= signed_seq:
            control = holds
        elif not holds:
            return "control_lapsed"
    return "holds" if control else "control_lapsed"


def native_recipient_of(lst, host_id, keys):
    """§1.3: the host's newest generation and current host_enc_key."""
    host = lst.hosts.get(host_id)
    if host is None:
        return {"reason": "unknown_host"}
    if host["removed"]:
        return {"reason": "host_removed"}
    key = lst.enc_keys.get(host_id)
    if key is None or key[1] != host["gen"]:
        return {"reason": "no_host_enc_key"}
    name = keys.name_of(key[0])
    return {"host_id": host_id, "host_trust_gen": host["gen"], "enc_kid": enc_kid(key[0]),
            "key": name[: -len("/enc")] if name and name.endswith("/enc") else name}


def native_claim(expect, wire):
    """§1.9: only a verified, intact copy claims (device_id, id), with its
    sealed_hash."""
    if expect["verdict"] == "open":
        device = expect["sender"][len("member:"):]
    elif expect["verdict"] == "refused_authenticated":
        device = expect["device_id"]
    else:
        return None
    return device, wire["body"]["id"], wire["body"]["sealed_hash"]


def native_relation(first, then):
    if first is None or then is None:
        return "no_claim"
    if first[:2] != then[:2]:
        return "distinct"
    return "duplicate" if first[2] == then[2] else "id_reused"


NATIVE_REASONS = [
    "wrong_kind", "malformed", "pin_mismatch",
    "not_for_this_host", "recipient_generation_not_current", "enc_key_not_accepted",
    "unknown_sender", "not_a_native", "removed_sender", "sender_not_active",
    "signed_at_head_before_member", "signed_at_head_wrong_hash",
    "bad_signature", "sealed_hash_mismatch",
    "bad_times", "lifetime_too_long", "expired", "created_too_far_ahead",
    "open_failed", "plaintext_null", "plaintext_too_large", "plaintext_malformed",
    "plaintext_mismatch", "attachments_not_allowed", "invalid_task",
]
NATIVE_STANDING_REASONS = [
    "signed_at_head_ahead", "unknown_sender", "not_a_native", "removed_sender",
    "sender_not_active", "signed_at_head_before_member", "no_control", "control_lapsed",
]


def check_native_envelope(file, data, report, context):
    """A native member's sealed object (designs/offline-tasks.md §1;
    host-work-v1 §11.5 "Native envelopes"). The entries: chained on log L,
    hashed, signed by dev-mac (a recovery_add by the genesis recovery key),
    each enc_sig by the host. Each object: its body's jcs and size, the
    signing input, the signature (by the key it names: P-256 low S or
    Ed25519; by nobody over a body changed after signing), info from the
    body's ten fields, sealed_hash, the open with the recipient key, the
    plaintext and its bound, the seal again from ikmE to the same bytes, and
    a builder's plaintext read strictly. Each check: the verdict and reason
    (an authenticated refusal's device, and whether it read the plaintext)
    derived from the bytes, the device list (L + chain) and the receiver,
    written here from the spec, and the plaintext an open gives; a host's
    reader (open_envelope) given a native's object. The claims, the
    standings and the recipients, derived the same way."""
    keys = context["keys"]
    mlog = context["membership_log"]
    log_l = mlog["log"]
    account_id, genesis = data["account_id"], data["genesis_hash"]
    entries = {v["label"]: v for v in data["entries"]}
    objects = {v["label"]: v for v in data["objects"]}
    dev_mac = b64u_decode(log_l[0]["entry"]["body"]["member"]["auth_key"]["pub"])
    recovery_key = keys.public("recovery", "sign")
    # The mailbox calls' put checks read their lists from these entries.
    context["native_entries"] = entries

    with report.case(file, "account") as case:
        case.equal((account_id, genesis), (mlog["account_id"], mlog["genesis_hash"]), "log L's account and genesis")
        case.check(len(entries) == len(data["entries"]) and len(objects) == len(data["objects"]), "labels used once")

    def chain_of(labels):
        return log_l + [entries[label] for label in labels]

    for vector in data["entries"]:
        with report.case(file, vector["label"]) as case:
            body = vector["entry"]["body"]
            before = chain_of(vector["chain"])
            text = jcs(body)
            case.equal(sha256(enc(["atem-membership-hash-v1", text])).hex(), vector["entry_hash"], "entry_hash")
            case.equal((body["seq"], body["prev_hash"]), (len(before) + 1, before[-1]["entry_hash"]), "follows L + chain")
            signing_input = enc(["atem-membership-entry-v1", text])
            sig = b64u_decode(vector["entry"]["sig"])
            if body["signer"] == "recovery":
                case.equal(body["action"], "recovery_add", "the recovery key signs a recovery_add")
                case.check(verify("ed25519", recovery_key, sig, signing_input), "ed25519 signature by the genesis recovery key")
            else:
                case.equal(body["signer"], "dev-mac", "signer")
                case.check(verify("p256", dev_mac, sig, signing_input), "p256 signature by dev-mac")
            if body["action"] in ("add", "recovery_add"):
                m = body["member"]
                name = m["device_id"]
                case.equal(b64u_decode(m["auth_key"]["pub"]), keys.public(name, "auth"), f"{name}'s auth key")
            if body["action"] == "host_enc_key":
                # The host's newest generation, its enc_sig by that add_host's
                # key, a key never set since: the verifier's own checks.
                verdict = entry_verdict(device_list([v["entry"] for v in before]), vector["entry"])[0]
                case.equal(verdict, ("valid",), "valid on L + chain")

    def key_of(name_part):
        name, part = name_part.split("/")
        return keys.keys[name][part].get("alg", "ed25519"), keys.public(name, part)

    plaintexts = {}
    for vector in data["objects"]:
        label = vector["label"]
        with report.case(file, label) as case:
            wire = vector["object"]
            body = wire["body"]
            native = vector["kind"] == "native"
            case.equal(body["type"], NATIVE_TYPE if native else "atem-envelope", "kind")
            text = jcs(body)
            case.equal(text, vector["jcs"], "jcs")
            case.check(len(text.encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            signing_input = native_signing_input(body) if native else mail_signing_input(body)
            case.equal(signing_input.hex(), vector["signing_input_hex"], "signing input")
            size = len(mail_wire_bytes(wire))
            case.check(size <= MAX_MAIL_OBJECT_BYTES, f"{size} bytes on the wire, within a 512 KiB mailbox call")
            sig = b64u_decode(wire["sig"])
            if "signed_with" in vector:
                alg, public = key_of(vector["signed_with"])
                case.check(verify(alg, public, sig, signing_input), f"{alg} signature by {vector['signed_with']}")
            if "edited_from" in vector:
                source = objects[vector["edited_from"]]
                case.equal(wire["sig"], source["object"]["sig"], f"{source['label']}'s signature")
                if body != source["object"]["body"]:
                    alg, public = key_of(source["signed_with"])
                    case.check(not verify(alg, public, sig, signing_input), "it signs another body")
            if "sealed_from" in vector:
                source = objects[vector["sealed_from"]]["object"]
                case.equal((wire["enc"], wire["ct"]), (source["enc"], source["ct"]), f"{vector['sealed_from']}'s sealed part")
            sealed = vector.get("sealed")
            if sealed is None:
                continue
            to = sealed["to"]
            case.equal(enc_kid(keys.public(to, "enc")), body["recipient"]["enc_kid"], f"enc_kid of {to}")
            info = native_seal_info(body)
            case.equal(info.hex(), sealed["info_hex"], "seal info from the body's ten fields")
            enc_bytes, ct = b64u_decode(wire["enc"]), b64u_decode(wire["ct"])
            sealed_hash = sha256(enc([enc_bytes, ct])).hex()
            case.equal((sealed_hash, sealed_hash), (sealed["sealed_hash"], body["sealed_hash"]), "sealed_hash = SHA-256(enc([enc, ct]))")
            ikm = sha256(enc(["atem-r9-test-ikm", sealed["ikm_label"]]))
            case.equal(ikm.hex(), sealed["ikmE_hex"], "ikmE from its label")
            plain = hpke_open(unhex(keys.keys[to]["enc"]["secret_hex"]), enc_bytes, ct, info)
            if "plaintext" in sealed:
                case.equal(plain.decode(), sealed["plaintext"], f"opens for {to}")
            else:
                case.equal((len(plain), sha256(plain).hex()), (sealed["plaintext_bytes"], sealed["plaintext_sha256"]), f"opens for {to}: its length and SHA-256")
            case.equal(hpke_seal(keys.public(to, "enc"), info, plain, ikm), (enc_bytes, ct), "sealed again from ikmE: the same enc and ct")
            plaintexts[label] = plain
            at_bound = {"task_max": 0, "task_over": 1}
            if label in at_bound:
                case.equal(len(plain), MAX_NATIVE_PLAINTEXT_BYTES + at_bound[label], "the plaintext at the bound")
            if vector["built"]:
                reason, value = native_plaintext(plain)
                case.equal((reason, value is not None and native_says(value, body)), (None, None), "a builder's plaintext: strict, canonical, what it says the body's")
                if native and value is not None:
                    # Review of row 2: a task's object over 4 KiB with the
                    # fewest spaces of pad, at least one; a stop unpadded.
                    raw = json.loads(plain)
                    case.equal(native_object_bytes(body, len(plain)), size, "the object's size from its parts")
                    if value["kind"] != "task":
                        case.check("pad" not in raw, "a stop is never padded")
                    elif "pad" in raw:
                        pad = raw["pad"]
                        case.check(pad != "" and set(pad) == {" "}, "a pad of spaces")
                        raw["pad"] = pad[:-1]
                        if raw["pad"] == "":
                            del raw["pad"]
                        less = native_object_bytes(body, len(jcs(raw).encode()))
                        case.check(size > NATIVE_RESERVED_OBJECT_BYTES >= less, f"padded over 4 KiB with the fewest spaces: {size}, {less} with one fewer")
                    else:
                        case.check(size > NATIVE_RESERVED_OBJECT_BYTES, f"a task over 4 KiB unpadded: {size}")

    for check in data["checks"]:
        with report.case(file, f"check {check['label']}") as case:
            receiver = check["receiver"]
            receiver_keys = {enc_kid(keys.public(name, "enc")): unhex(keys.keys[name]["enc"]["secret_hex"]) for name in receiver["keys"]}
            generated = {enc_kid(keys.public(name, "enc")) for name in receiver["generated"]}
            wire = objects[check["object"]]["object"]
            chain = chain_of(check["chain"])
            if check["call"] == "open_native_envelope":
                lst = NativeList(account_id, genesis, chain, check.get("wait_ended", False))
                got, plain = native_verdict(wire, lst, receiver, receiver_keys, generated, check["now"])
            else:
                hosts = device_list([v["entry"] for v in chain])
                got, plain = mail_verdict(wire, check["call"], hosts, receiver_keys, generated, receiver, check["now"], None)
            case.equal(got, check["expect"], f"{check['call']} on L + {len(check['chain'])}: {got['verdict']} {got.get('reason', '')}")
            if plain is not None:
                sealed_plain = json.loads(plaintexts[check["object"]])
                sealed_plain.pop("pad", None)
                case.equal(plain, jcs(sealed_plain).encode(), "the plaintext the object sealed, a task's pad dropped")

    checks = {c["label"]: c for c in data["checks"]}
    for claim in data["claims"]:
        with report.case(file, f"claim {claim['label']}") as case:
            first, then = checks[claim["first"]], checks[claim["then"]]
            got = native_relation(
                native_claim(first["expect"], objects[first["object"]]["object"]),
                native_claim(then["expect"], objects[then["object"]]["object"]),
            )
            case.equal(got, claim["expect"], f"{claim['first']} then {claim['then']}")

    for standing in data["standings"]:
        with report.case(file, f"standing {standing['label']}") as case:
            lst = NativeList(account_id, genesis, chain_of(standing["chain"]), standing.get("wait_ended", False))
            got = native_standing_of(lst, standing["device_id"], standing["signed_seq"])
            case.equal(got, standing["expect"], f"{standing['device_id']} signed at {standing['signed_seq']}")

    for recipient in data["recipients"]:
        with report.case(file, f"recipient {recipient['label']}") as case:
            lst = NativeList(account_id, genesis, chain_of(recipient["chain"]))
            case.equal(native_recipient_of(lst, recipient["host_id"], keys), recipient["expect"], recipient["host_id"])

    with report.case(file, "coverage") as case:
        reasons = {c["expect"].get("reason") for c in data["checks"]} - {None}
        case.check(set(NATIVE_REASONS) <= reasons, f"every reason of the checks ({len(reasons)})", f"missing {sorted(set(NATIVE_REASONS) - reasons)}")
        case.equal({c["expect"]["verdict"] for c in data["checks"]}, {"open", "pending", "refused", "refused_authenticated"}, "every verdict")
        standings = {s["expect"] for s in data["standings"]}
        case.equal(standings, set(NATIVE_STANDING_REASONS) | {"holds"}, "every standing")
        recipients = {r["expect"].get("reason") for r in data["recipients"]} - {None}
        case.equal(recipients, {"unknown_host", "host_removed", "no_host_enc_key"}, "every recipient refusal")
        case.equal({c["expect"] for c in data["claims"]}, {"duplicate", "id_reused", "distinct", "no_claim"}, "every claim relation")
        kinds = set()
        for v in data["objects"]:
            text = v.get("sealed", {}).get("plaintext")
            if v["built"] and text is not None:
                value = json.loads(text)
                kinds.add(value["kind"] + ("+rollback" if "rollback" in value else ""))
        case.equal(kinds, {"task", "cancel", "interrupt", "interrupt+rollback"}, "a built object of every kind")
        algs = {key_of(objects[c["object"]]["signed_with"])[0] for c in data["checks"] if c["expect"]["verdict"] == "open"}
        case.equal(algs, {"p256", "ed25519"}, "opens signed by a P-256 and an Ed25519 native")


# ------------------------------------------------ r9-vectors-station-calls

# The Station calls of host-work-v1 §11.4 (design I.5.8): a reader written
# from the spec's "Every message is read strictly" rules, the grammars and
# bounds of the wire rules 1 to 9, and the refusals. No code of this
# repository: the file's every text is read by it, valid and refused.
RELAY_MAX_BYTES = 262144  # R9.9: every relay message, as sent, before any parse
RELAY_MAX_ITEMS = 64  # records, results, feeds and entries (wire rule 1)
RELAY_MAX_DEPTH = 128  # the strict parser's nesting bound
SAFE_MAX = 2**53 - 1
RELAY_ID = r"[A-Za-z0-9._:-]{1,128}"
RELAY_EFFECTS = ["revocation", "interrupt", "hold", "release", "cover"]
RELAY_RESULTS = ["applied", "duplicate", "pending", "refused"]
# Wire rule 3: the effects a record's result names, in this order.
RECORD_EFFECT_SETS = [["cover"], ["revocation"], ["revocation", "interrupt"], ["hold"], ["release"], ["interrupt"]]
STATION_TO_HOST_OPS = ["control_sync_result", "heads", "membership_fetch_result", "control_sync_refused", "membership_fetch_refused", "control_ack_refused"]
HOST_TO_STATION_OPS = ["control_sync", "control_ack", "membership_fetch"]


def relay_parse(text):
    """One strict I-JSON parse: no duplicate key, integers only and at most
    2^53 - 1, no lone surrogate, nesting within the bound."""

    def safe_int(digits):
        n = int(digits)
        if abs(n) > SAFE_MAX:
            raise NotStrict(f"unsafe integer {digits}")
        return n

    value = json.loads(
        text,
        object_pairs_hook=_no_duplicates,
        parse_float=_no_float,
        parse_int=safe_int,
        parse_constant=_no_constant,
    )

    def walk(v):
        if isinstance(v, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in v):
                raise NotStrict("lone surrogate")
        elif isinstance(v, list):
            for item in v:
                walk(item)
        elif isinstance(v, dict):
            for key, item in v.items():
                walk(key)
                walk(item)

    # Nesting counts containers: the message's own object is the first.
    def container_depth(v):
        if isinstance(v, list):
            return 1 + max((container_depth(i) for i in v), default=0)
        if isinstance(v, dict):
            return 1 + max((container_depth(i) for i in v.values()), default=0)
        return 0

    if container_depth(value) > RELAY_MAX_DEPTH:
        raise NotStrict("nesting too deep")
    walk(value)
    return value


def relay_origin_ok(origin):
    """An origin exact as station_route::normalize_relay writes it: https, or
    http on a loopback IP literal; a lowercase host; a port only when it
    isn't the scheme's default; no credentials, path, query or fragment."""
    if not isinstance(origin, str) or not origin.isascii() or len(origin) > 1024:
        return False
    m = re.fullmatch(r"(https|http)://(\[::1\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::([0-9]{1,5}))?", origin)
    if m is None:
        return False
    scheme, host, port = m.groups()
    if port is not None:
        if port.startswith("0") or not 1 <= int(port) <= 65535 or int(port) == {"https": 443, "http": 80}[scheme]:
            return False
    if scheme == "http":
        return host == "[::1]" or (re.fullmatch(r"127(?:\.[0-9]{1,3}){3}", host) is not None and all(int(p) <= 255 for p in host.split(".")))
    return True


def _relay_exact(obj, allowed):
    """An object with only the fields `allowed` names (its absent ones are the caller's)."""
    if not isinstance(obj, dict):
        raise Refused("malformed")
    if any(key not in allowed for key in obj):
        raise Refused("unknown_field")
    return obj


def _relay_text(obj, key):
    value = obj.get(key)
    if not isinstance(value, str):
        raise Refused("malformed")
    return value


def _relay_uint(obj, key):
    value = obj.get(key)
    if type(value) is not int or value < 0:
        raise Refused("malformed")
    return value


def _relay_array(obj, key, most):
    items = obj.get(key)
    if not isinstance(items, list):
        raise Refused("malformed")
    if len(items) > most:
        raise Refused("too_large")
    return items


def _relay_hex32(text):
    if re.fullmatch(HEX64, text) is None:
        raise Refused("malformed")
    return text


def _relay_head(value):
    head = _relay_exact(value, ["seq", "hash"])
    seq = _relay_uint(head, "seq")
    _relay_hex32(_relay_text(head, "hash"))
    if seq < 1:
        raise Refused("malformed")
    return head


def _relay_origin(text):
    if not relay_origin_ok(text):
        raise Refused("malformed")


def _relay_uuid4(text):
    if re.fullmatch(UUID_V4, text) is None:
        raise Refused("malformed")


def _read_control_sync(v):
    _relay_exact(v, ["type", "op", "request_id", "origin", "feed_id", "after"])
    # Correlation (amended in place, #164 comment 6858189009): the call's id,
    # required, a lowercase UUID v4.
    _relay_uuid4(_relay_text(v, "request_id"))
    origin = _relay_text(v, "origin")
    feed = v.get("feed_id") if "feed_id" in v else None
    if "feed_id" in v and not isinstance(feed, str):
        raise Refused("malformed")  # an optional field is omitted, never null
    after = _relay_uint(v, "after")
    _relay_origin(origin)
    if feed is not None:
        _relay_uuid4(feed)
    elif after != 0:
        raise Refused("malformed")  # wire rule 2: a cursor belongs to a feed


def _read_control_sync_result(v):
    _relay_exact(v, ["type", "op", "request_id", "origin", "feed_id", "after", "head", "station_time", "records"])
    items = _relay_array(v, "records", RELAY_MAX_ITEMS)
    seqs = []
    for item in items:
        _relay_exact(item, ["feed_seq", "record"])
        if "record" not in item:
            raise Refused("malformed")  # of any JSON type, but there
        seqs.append(_relay_uint(item, "feed_seq"))
    # Correlation: the call's id as it sent it, and its `after`, echoed.
    _relay_uuid4(_relay_text(v, "request_id"))
    after = _relay_uint(v, "after")
    origin, feed = _relay_text(v, "origin"), _relay_text(v, "feed_id")
    head = _relay_uint(v, "head")
    _relay_uint(v, "station_time")
    _relay_origin(origin)
    _relay_uuid4(feed)
    # Wire rule 7: strictly after the echoed `after`, ascending, none above
    # `head` (gaps legal); with `head` below `after`, no record at all.
    previous = after
    for seq in seqs:
        if seq <= previous or seq > head:
            raise Refused("malformed")
        previous = seq


def _read_heads(v):
    _relay_exact(v, ["type", "op", "feeds", "membership"])
    feeds = []
    for item in _relay_array(v, "feeds", RELAY_MAX_ITEMS):
        _relay_exact(item, ["origin", "feed_id", "head", "station_time"])
        origin, feed = _relay_text(item, "origin"), _relay_text(item, "feed_id")
        _relay_uint(item, "head")
        _relay_uint(item, "station_time")
        _relay_origin(origin)
        _relay_uuid4(feed)
        feeds.append((origin, feed))
    if "membership" not in v:
        raise Refused("malformed")
    _relay_head(v["membership"])
    if len(set(feeds)) != len(feeds):
        raise Refused("malformed")  # wire rule 6: an (origin, feed_id) once


# An effect's reason (O5): 1 to 64 bytes of [a-z0-9_], only beside an
# effect not in force; a code outside the vocabulary is read, unrecognized.
RELAY_WHY = r"[a-z0-9_]{1,64}"


def _relay_effects(result):
    items = result.get("effects")
    if not isinstance(items, list) or not 1 <= len(items) <= 2:
        raise Refused("malformed")
    out = []
    for item in items:
        _relay_exact(item, ["effect", "result", "why"])
        effect, outcome = _relay_text(item, "effect"), _relay_text(item, "result")
        if effect not in RELAY_EFFECTS or outcome not in RELAY_RESULTS:
            raise Refused("malformed")
        if "why" in item:
            why = item["why"]
            if not isinstance(why, str) or re.fullmatch(RELAY_WHY, why) is None:
                raise Refused("malformed")  # null, not a text, empty, over 64 bytes, another character
            if outcome not in ("pending", "refused"):
                raise Refused("malformed")  # a reason says why an effect isn't in force
        out.append((effect, outcome))
    return out


def _read_control_ack(v):
    _relay_exact(v, ["type", "op", "account_id", "genesis_hash", "host_id", "host_trust_gen", "origin", "feed_id", "cursor", "results"])
    parsed = []
    for result in _relay_array(v, "results", RELAY_MAX_ITEMS):
        _relay_exact(result, ["record_id", "effects"])
        parsed.append((_relay_text(result, "record_id"), _relay_effects(result)))
    account_id = _relay_text(v, "account_id")
    _relay_hex32(_relay_text(v, "genesis_hash"))
    host_id = _relay_text(v, "host_id")
    gen = _relay_uint(v, "host_trust_gen")
    origin, feed = _relay_text(v, "origin"), _relay_text(v, "feed_id")
    _relay_uint(v, "cursor")
    if not 1 <= len(account_id.encode()) <= 128 or re.fullmatch(RELAY_ID, host_id) is None or gen < 1:
        raise Refused("malformed")
    _relay_origin(origin)
    _relay_uuid4(feed)
    records = set()
    for record_id, effects in parsed:
        _relay_uuid4(record_id)
        if [e for e, _ in effects] not in RECORD_EFFECT_SETS:
            raise Refused("malformed")  # wire rule 3
        if record_id in records:
            raise Refused("malformed")  # wire rule 6: nothing twice
        records.add(record_id)


def _read_membership_fetch(v):
    _relay_exact(v, ["type", "op", "after"])
    _relay_uint(v, "after")


def _read_membership_fetch_result(v):
    _relay_exact(v, ["type", "op", "head", "entries"])
    for entry in _relay_array(v, "entries", RELAY_MAX_ITEMS):
        # A signed object: {body, sig}; its body is the device-list checks' (R9.3).
        if not isinstance(entry, dict) or not isinstance(entry.get("body"), dict) or not isinstance(entry.get("sig"), str):
            raise Refused("malformed")
    if "head" not in v:
        raise Refused("malformed")
    _relay_head(v["head"])


def _read_refusal(v):
    _relay_exact(v, ["type", "op", "code"])
    if _relay_text(v, "code") != "forbidden":
        raise Refused("malformed")  # exactly `forbidden` in this version


# Unlock custody's frames (e2e-encryption.md "Unlock custody (#234)", "The
# Station"): a put's outcomes, the order's four, then its refusals in the
# order of its checks.
CUSTODY_ORDER_OUTCOMES = ["stored", "unchanged", "custody_conflict", "custody_superseded"]
CUSTODY_PUT_REFUSALS = [
    "malformed", "not_this_host", "binding", "head_unknown", "host_not_current",
    "host_trust_gen_not_current", "bad_signature", "head_mismatch", "not_a_custodian",
    "not_for_this_key", "bad_sealed",
]
# The refusals whose put names no slot of the link's host: no stored (Atem's
# reading, for Astation's agreement).
CUSTODY_NO_SLOT = ["malformed", "not_this_host"]


def _read_custody_put(v):
    _relay_exact(v, ["type", "op", "request_id", "object"])
    _relay_uuid4(_relay_text(v, "request_id"))
    # A JSON object, kept as its text: its own checks are the put's (whose
    # malformed is an outcome the Station answers), not the frame's.
    if not isinstance(v.get("object"), dict):
        raise Refused("malformed")


def _read_custody_put_result(v):
    _relay_exact(v, ["type", "op", "request_id", "outcome", "stored"])
    _relay_uuid4(_relay_text(v, "request_id"))
    outcome = _relay_text(v, "outcome")
    if outcome not in CUSTODY_ORDER_OUTCOMES + CUSTODY_PUT_REFUSALS:
        raise Refused("malformed")
    if "stored" in v:
        # Absent when the slot is empty, never null (ruling O21).
        if not isinstance(v["stored"], dict) or outcome in CUSTODY_NO_SLOT:
            raise Refused("malformed")
    elif outcome in CUSTODY_ORDER_OUTCOMES:
        raise Refused("malformed")  # the slot holds a copy after the order's four


RELAY_READERS = {
    "to_station": {
        "control_sync": _read_control_sync,
        "control_ack": _read_control_ack,
        "membership_fetch": _read_membership_fetch,
        "custody_put": _read_custody_put,
    },
    "to_host": {
        "control_sync_result": _read_control_sync_result,
        "heads": _read_heads,
        "membership_fetch_result": _read_membership_fetch_result,
        "control_sync_refused": _read_refusal,
        "membership_fetch_refused": _read_refusal,
        "control_ack_refused": _read_refusal,
        "custody_put_result": _read_custody_put_result,
    },
}


def read_relay(text, reader):
    """(message, None) if the reader (`to_station`: a host's calls, `to_host`:
    a Station's messages) reads `text` as sent, else (None, the code it
    refuses it with): the size bound before any parse, one strict parse, a
    relay message of an op this reader reads, then that message's rules."""
    try:
        if len(text.encode("utf-8")) > RELAY_MAX_BYTES:
            raise Refused("too_large")
        try:
            value = relay_parse(text)
        except (NotStrict, ValueError, RecursionError):
            raise Refused("not_strict")
        op = value.get("op") if isinstance(value, dict) and value.get("type") == "relay" else None
        reader_for = RELAY_READERS[reader].get(op) if isinstance(op, str) else None
        if reader_for is None:
            raise Refused("wrong_message")
        reader_for(value)
        return value, None
    except Refused as refused:
        return None, refused.code


def relay_sync_verdict(call, result):
    """Whether the page `result` answers the call `call` (both read): the
    same request_id, origin, feed when the call named one (a call that named
    none, from 0, is answered on whichever feed the page names) and after;
    else the first of those that differs. The link generation, account and
    genesis are the caller's to compare."""
    if result["request_id"] != call["request_id"]:
        return "request_id"
    if result["origin"] != call["origin"]:
        return "origin"
    if "feed_id" in call and result["feed_id"] != call["feed_id"]:
        return "feed_id"
    if result["after"] != call["after"]:
        return "after"
    return "answers"


# The refused forms of correlation the file must hold (a result on another
# feed than its call's is a matching case: no reader sees the call).
CORRELATION_REFUSALS = {
    "control_sync_request_id_missing", "control_sync_request_id_upper_case", "control_sync_request_id_not_uuid_v4",
    "control_sync_result_request_id_missing", "control_sync_result_request_id_upper_case",
    "control_sync_result_request_id_not_uuid_v4", "control_sync_result_after_missing",
    "control_sync_result_record_at_after", "control_sync_result_record_below_after",
    "control_sync_result_head_below_after_with_records",
}
SYNC_VERDICTS = {"answers", "request_id", "origin", "feed_id", "after"}


def compact_ijson(value):
    """RFC 8785's compact text of a message: keys in UTF-16 order, no
    whitespace, integers and strings as the check's `jcs`, and `null` where a
    record is any JSON value."""
    if value is None:
        return "null"
    if isinstance(value, list):
        return "[" + ",".join(compact_ijson(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(k) + ":" + compact_ijson(value[k]) for k in keys) + "}"
    return jcs(value)


def check_station_calls(file, data, report, context):
    """The Station calls' goldens (host-work-v1 §11.4). Every valid text is
    strict I-JSON whose compact form in RFC 8785 key order is the text; this
    file's own reader (written here from the spec) reads it as its direction
    says, its fields are the text's and the other direction refuses it; what
    the text names is the other vectors': a feed of the control vectors'
    stations, records, device-list entries and heads of log L, effects as each
    record's action carries them (wire rule 3), each page record's parse
    verdict as the control vectors list it. Every invalid text is refused by
    that reader with the code the file says, a bounded text (`wire_fill`) is
    built here to its size: exactly the bound (`at_the_bound`) is read, one
    byte over and 300,000 bytes are `too_large`, for each call that can carry
    a large page (a page's record, a fetch result's entry), so a reader that
    allowed more for either (the 512 KiB of stage 3's mailbox calls is no
    exemption for `membership_fetch_result`) fails. A record that is not a
    JSON object is `malformed` to the signed-object parse (R9.1: a signed
    object is an object), derived here. An effect's typed reason (O5) is
    read by the same rules as the Rust reader: absent, or 1 to 64 bytes of
    [a-z0-9_] beside `pending` or `refused`, a code outside the vocabulary
    read as unrecognized. Correlation (#164 comment 6858189009): a call's
    `request_id` and a result's echoed `request_id` and `after` are read by
    the same rules (required, a lowercase UUID v4; a safe whole number), a
    page's records strictly after its `after`; each `matching` case's
    verdict is this file's own matcher's (the same id, origin, feed when the
    call named one, and after; else the first that differs). The builders'
    exact bytes are the Rust runner's (`station_calls_build_byte_for_byte`)
    and the binding suites'."""
    mlog = context["membership_log"]
    control = context["host_work_control"]
    with report.case(file, "bound") as case:
        case.equal(data["max_message_bytes"], RELAY_MAX_BYTES, "R9.9's 262,144 bytes for every relay message")
        case.equal(sorted(data), ["at_the_bound", "calls", "custody", "invalid", "kind", "matching", "max_message_bytes", "name", "note", "requires", "why_codes"], "fields")
        codes = data["why_codes"]
        case.check(len(set(codes)) == len(codes) and set(codes) == WHY_CODES, "why_codes: the vocabulary of reasons, each code once (O5)", f"got {codes}")
        case.check(all(re.fullmatch(RELAY_WHY, c) for c in codes), "each code a reason's form")

    stations = {(s["origin"], s["feed_id"]) for s in control["stations"].values()}
    records = {compact_ijson(v["record"]): v for v in control["records"]}
    log_entries = mlog["log"]
    head = mlog["head"]

    def record_effects(body):
        action = body["action"]
        if action == "revoke":
            return ["revocation", "interrupt"] if body.get("interrupt_running") else ["revocation"]
        return {"cover": ["cover"], "hold": ["hold"], "release": ["release"], "interrupt_running": ["interrupt"]}[action]

    names = set()
    ops = {}
    fetch_after = None
    sync_ids = []
    for call in data["calls"]:
        name, op, direction = call["name"], call["op"], call["direction"]
        with report.case(file, f"call {name}") as case:
            case.check(name not in names and re.fullmatch(r"[a-z0-9_]+", name) is not None, "a name of its own")
            names.add(name)
            wire = call["wire"]
            case.equal(sorted(k for k in call if k not in ("judged", "hand_assembled")), ["direction", "fields", "name", "note", "op", "wire"], "case fields")
            # A page with a record the parser refuses is a builder's page with
            # the records put in their slots, and says so (exactly then).
            case.equal(
                call.get("hand_assembled", False),
                op == "control_sync_result" and any(not j["parses"] for j in call["judged"]),
                "hand_assembled exactly when a page record doesn't parse",
            )
            case.equal(direction, "to_host" if op in STATION_TO_HOST_OPS else "to_station", "its direction")
            case.check(len(wire.encode()) <= RELAY_MAX_BYTES, "within 262,144 bytes")
            message, code = read_relay(wire, direction)
            case.equal(code, None, "read by its side's reader")
            if message is None:
                continue
            ops.setdefault(op, []).append(name)
            case.equal(message["op"], op, "its op")
            case.equal(compact_ijson(message), wire, "compact RFC 8785 text of its own parse")
            case.equal({k: v for k, v in message.items() if k not in ("type", "op")}, call["fields"], "fields are the text's")
            other = "to_host" if direction == "to_station" else "to_station"
            case.equal(read_relay(wire, other)[1], "wrong_message", "the other side refuses it")
            f = call["fields"]
            if op in ("control_sync", "control_sync_result", "control_ack"):
                case.check(
                    (f["origin"], f.get("feed_id")) in stations or (op == "control_sync" and "feed_id" not in f and any(f["origin"] == o for o, _ in stations)),
                    "a feed of the control vectors' stations",
                )
            if op == "control_sync":
                sync_ids.append(f["request_id"])
            if op == "control_sync_result":
                # Correlation: none of its records at or below its after.
                case.check(all(r["feed_seq"] > f["after"] for r in f["records"]), "records strictly after the echoed after")
                if f["head"] < f["after"]:
                    case.equal(f["records"], [], "head below after: no record (the host rescans)")
                judged = call["judged"]
                case.equal([j["feed_seq"] for j in judged], [r["feed_seq"] for r in f["records"]], "judged parallel to the records")
                for r, j in zip(f["records"], judged):
                    vector = records.get(compact_ijson(r["record"]))
                    if vector is not None:
                        parses = "parse_error" not in vector
                        case.equal(j["parses"], parses, f"record {r['feed_seq']} ({vector['label']}) parses as the control vectors say")
                        if parses:
                            case.equal(j["record_id"], vector["record"]["body"]["record_id"], f"record {r['feed_seq']}: its record_id")
                        else:
                            case.equal(j["error"], vector["parse_error"], f"record {r['feed_seq']}: its parse error")
                    elif not isinstance(r["record"], dict):
                        # Not a JSON object: the signed-object parse refuses it as malformed.
                        case.equal({k: v for k, v in j.items() if k != "feed_seq"}, {"parses": False, "error": "malformed"}, f"record {r['feed_seq']}: not an object, malformed")
                    else:
                        case.check(j["parses"] is False and isinstance(j.get("error"), str) and j["error"] != "", f"record {r['feed_seq']}: not a vectors' record, no record")
            if op == "heads":
                case.equal(f["membership"], head, "the device list's head: log L's")
                case.check(all(isinstance(x["head"], int) for x in f["feeds"]), "feeds with heads")
            if op == "control_ack":
                case.equal((f["account_id"], f["genesis_hash"]), (mlog["account_id"], mlog["genesis_hash"]), "log L's account and genesis")
                # A record_id names one record, but the vectors reuse some on
                # purpose (the conflicting-id records): the effects are those
                # of a record that carries the id.
                by_id = {}
                for v in control["records"]:
                    if "parse_error" not in v:
                        by_id.setdefault(v["record"]["body"]["record_id"], []).append(v["record"]["body"])
                # Typed reasons (O5): the vocabulary's codes, but in the
                # golden of a later version's, which carries codes outside it.
                whys = [e["why"] for r in f["results"] for e in r["effects"] if "why" in e]
                if "unrecognized" in name:
                    case.check(any(w not in WHY_CODES for w in whys), "reasons outside the vocabulary: read, unrecognized")
                else:
                    case.check(all(w in WHY_CODES for w in whys), "each reason a code of the vocabulary", f"got {whys}")
                for result in f["results"]:
                    effects = [e["effect"] for e in result["effects"]]
                    bodies = by_id.get(result["record_id"])
                    if bodies is not None:
                        case.check(effects in [record_effects(b) for b in bodies], f"{result['record_id'][-4:]}: the effects its {bodies[0]['action']} carries", f"got {effects}")
            if op == "membership_fetch":
                fetch_after = f["after"]
            if op == "membership_fetch_result":
                top = f["head"]["seq"]
                case.equal(f["head"], head, "the Station's head: log L's")
                case.equal(f["head"]["hash"], log_entries[top - 1]["entry_hash"], "its hash is the head entry's")
                want = [e["entry"] for e in log_entries[(fetch_after if name == "membership_fetch_result" else top):top]]
                case.equal(f["entries"], want, "the entries after the host's seq: log L's")
            if op.endswith("_refused"):
                case.equal(wire, '{"code":"forbidden","op":"%s","type":"relay"}' % op, "exactly the agreed refusal")
    with report.case(file, "calls: coverage") as case:
        case.equal(sorted(ops), sorted(HOST_TO_STATION_OPS + STATION_TO_HOST_OPS), "all six calls and all three refusals")
        case.check(len(ops["control_ack"]) >= 5 and len(ops["control_sync_result"]) >= 3, "ack and page forms")
        case.check(len(set(sync_ids)) == len(sync_ids), "each call's request_id its own (a fresh one for every call)")
        case.check(
            any(c["op"] == "control_sync_result" and c["fields"]["head"] < c["fields"]["after"] for c in data["calls"]),
            "a page whose head is below its after (a feed gone back)",
        )
        case.check(
            any(c["op"] == "control_sync" and "feed_id" in c["fields"] and c["fields"]["after"] == 0 for c in data["calls"]),
            "a call that names its feed and asks from 0 (a first read or a rescan; asked by Astation, #156 comment 6885246159)",
        )

    # Correlation (amended in place on Astation's request, #164 comment
    # 6858189009): each case's calls and result read by this file's readers,
    # each a builder's compact text, and this file's own matcher's verdict on
    # the result for each call, as the file says.
    matched = set()
    seen_verdicts = set()
    for m in data["matching"]:
        name = m["name"]
        with report.case(file, f"matching {name}") as case:
            case.equal(sorted(m), ["calls", "name", "note", "result", "verdicts"], "case fields")
            case.check(name not in matched and name not in names and re.fullmatch(r"[a-z0-9_]+", name) is not None, "a name of its own")
            matched.add(name)
            result, code = read_relay(m["result"], "to_host")
            case.equal((code, result and result["op"]), (None, "control_sync_result"), "the result: a control_sync_result")
            case.equal(len(m["calls"]), len(m["verdicts"]), "a verdict for each call")
            case.check(len(m["calls"]) >= 1, "at least one call")
            if result is not None:
                case.equal(compact_ijson(result), m["result"], "the result: its compact text")
            for i, (text, verdict) in enumerate(zip(m["calls"], m["verdicts"])):
                call, code = read_relay(text, "to_station")
                case.equal((code, call and call["op"]), (None, "control_sync"), f"call {i}: a control_sync")
                case.check(verdict in SYNC_VERDICTS, f"call {i}: a verdict", f"got {verdict}")
                if call is None or result is None:
                    continue
                case.equal(compact_ijson(call), text, f"call {i}: its compact text")
                case.equal(relay_sync_verdict(call, result), verdict, f"call {i}: the verdict")
                seen_verdicts.add(verdict)
    with report.case(file, "matching: coverage") as case:
        case.equal(seen_verdicts, SYNC_VERDICTS, "every verdict: answers and each field that can differ")
        case.check(
            {"two_calls_at_the_same_cursor", "a_late_reply_to_a_retired_call", "discovery_answered_on_the_current_feed", "another_feed",
             "a_named_feed_read_from_0_answers_on_its_feed", "a_named_feed_read_from_0_is_answered_on_that_feed_only"} <= matched,
            "two calls at one cursor, a retired call's late reply, discovery, a result on another feed, a named feed read from 0 (answered on that feed only)",
            f"got {sorted(matched)}",
        )
        # A named feed's read from 0 is no discovery: the page that answers
        # a discovery call, on another feed, answers it nothing.
        named_0 = [m for m in data["matching"] if m["name"] == "a_named_feed_read_from_0_is_answered_on_that_feed_only"]
        if named_0:
            calls = [read_relay(t, "to_station")[0] for t in named_0[0]["calls"]]
            case.check(
                len(calls) == 1 and calls[0] is not None and "feed_id" in calls[0] and calls[0]["after"] == 0
                and named_0[0]["verdicts"] == ["feed_id"],
                "a call naming its feed from 0, refused on another feed",
            )
        same_cursor = [m for m in data["matching"] if m["name"] == "two_calls_at_the_same_cursor"]
        if same_cursor:
            calls = [read_relay(t, "to_station")[0] for t in same_cursor[0]["calls"]]
            case.check(
                len(calls) == 2 and all(calls) and calls[0]["request_id"] != calls[1]["request_id"]
                and {k: v for k, v in calls[0].items() if k != "request_id"} == {k: v for k, v in calls[1].items() if k != "request_id"},
                "two calls that differ only by their request_id",
            )

    # Exactly the bound is read: the reader that refuses it is a byte too
    # strict, and the one that allows more than the bound for a fetch result
    # is refused by the invalid texts below.
    seen_bound = set()
    with report.case(file, "at the bound") as case:
        log_bodies = [e["entry"]["body"] for e in log_entries]
        for bound in data["at_the_bound"]:
            name = bound["name"]
            case.equal(sorted(bound), ["accepts", "direction", "name", "note", "op", "wire_fill"], f"{name}: case fields")
            fill = bound["wire_fill"]
            wire = fill["prefix"] + fill["fill"] * fill["count"] + fill["suffix"]
            case.equal((len(wire.encode()), fill["bytes"]), (RELAY_MAX_BYTES, RELAY_MAX_BYTES), f"{name}: built to exactly 262,144 bytes")
            case.check(name not in names, f"{name}: a name of its own")
            message, code = read_relay(wire, bound["direction"])
            case.equal(code, None, f"{name}: read")
            if message is not None:
                accepts = bound["accepts"]
                if bound["op"] == "control_sync_result":
                    case.equal((message["head"], len(message["records"])), (accepts["head"], accepts["records"]), f"{name}: head and records")
                    # Not a JSON object: not a record (the page stands).
                    case.equal([isinstance(r["record"], dict) for r in message["records"]], accepts["records_parse"], f"{name}: which records can parse")
                else:
                    case.equal((message["head"], len(message["entries"])), (accepts["head"], accepts["entries"]), f"{name}: head and entries")
                    case.equal(message["head"], head, f"{name}: log L's head")
                    entry = message["entries"][0]
                    case.check(entry["body"] in log_bodies, f"{name}: the entry's body is log L's")
                    case.check(any(entry["sig"].startswith(e["entry"]["sig"]) for e in log_entries), f"{name}: its signature is log L's, padded")
                case.equal(read_relay(wire, "to_station")[1], "wrong_message", f"{name}: the other side refuses it")
            seen_bound.add(bound["op"])
        case.equal(seen_bound, {"control_sync_result", "membership_fetch_result"}, "a text at the bound for each call that can carry a large page")

    by_op = {}
    for bad in data["invalid"]:
        by_op.setdefault(bad["op"], []).append(bad)
    codes = set()
    seen = set()
    for op in HOST_TO_STATION_OPS + STATION_TO_HOST_OPS:
        with report.case(file, f"invalid {op}") as case:
            for bad in by_op.get(op, []):
                name = bad["name"]
                case.check(name not in seen and name not in names, f"{name}: a name of its own")
                seen.add(name)
                if "wire_fill" in bad:
                    fill = bad["wire_fill"]
                    wire = fill["prefix"] + fill["fill"] * fill["count"] + fill["suffix"]
                    case.equal(len(wire.encode()), fill["bytes"], f"{name}: built to its size")
                    case.check(fill["bytes"] in (RELAY_MAX_BYTES + 1, 300000), f"{name}: one byte over the bound, or 300,000 bytes")
                else:
                    wire = bad["wire"]
                case.equal(sorted(k for k in bad if k not in ("wire", "wire_fill")), ["code", "name", "op", "reader"], f"{name}: case fields")
                case.equal(read_relay(wire, bad["reader"])[1], bad["code"], f"{name}: refused {bad['code']}")
                codes.add(bad["code"])
            case.check(by_op.get(op), "refused variants")
    with report.case(file, "invalid: coverage") as case:
        case.equal(sorted(by_op), sorted(HOST_TO_STATION_OPS + STATION_TO_HOST_OPS), "every call and refusal has refused variants")
        case.equal(codes, {"too_large", "not_strict", "wrong_message", "unknown_field", "malformed"}, "every refusal code")
        sized = {(b["op"], b["wire_fill"]["bytes"]) for b in data["invalid"] if "wire_fill" in b}
        case.equal(
            sized,
            {(op, n) for op in ("control_sync_result", "membership_fetch_result") for n in (RELAY_MAX_BYTES + 1, 300000)},
            "the byte bound refused one byte over and at 300,000, for a page and a fetch result",
        )
        case.equal(sum("wire_fill" in b for b in data["invalid"]), 4, "four texts over the byte bound")
        reasons = {
            "control_ack_why_null", "control_ack_why_not_a_string", "control_ack_why_empty",
            "control_ack_why_over_64_bytes", "control_ack_why_upper_case", "control_ack_why_outside_the_characters",
            "control_ack_why_beside_applied", "control_ack_why_beside_duplicate", "control_ack_why_duplicate_key",
        }
        case.check(reasons <= seen, "every refused form of a reason (O5)", f"missing {sorted(reasons - seen)}")
        case.check(CORRELATION_REFUSALS <= seen, "every refused form of correlation", f"missing {sorted(CORRELATION_REFUSALS - seen)}")
        case.check(
            {"control_ack_with_reasons", "control_ack_with_unrecognized_reasons"} <= names,
            "goldens with reasons and with a later version's reasons",
        )
        counts = {b["name"] for b in data["invalid"] if b["code"] == "too_large"}
        case.check({"control_sync_result_65_records", "heads_65_feeds", "control_ack_65_results", "membership_fetch_result_65_entries"} <= counts, "65 records, feeds, results and entries")
    check_custody_frames(file, data["custody"], report, context, names | seen | matched)


# Every refused form of a custody frame the file must hold.
CUSTODY_REFUSALS = {
    "custody_put_unknown_field", "custody_put_request_id_missing", "custody_put_request_id_upper_case",
    "custody_put_request_id_not_uuid_v4", "custody_put_object_missing", "custody_put_object_null",
    "custody_put_object_a_string", "custody_put_object_an_array", "custody_put_object_with_a_duplicate_key",
    "custody_put_read_by_a_host", "custody_put_result_unknown_field", "custody_put_result_request_id_missing",
    "custody_put_result_outcome_missing", "custody_put_result_outcome_unknown", "custody_put_result_outcome_a_reads_code",
    "custody_put_result_outcome_list_behind", "custody_put_result_stored_null", "custody_put_result_stored_a_string",
    "custody_put_result_stored_without_stored", "custody_put_result_unchanged_without_stored",
    "custody_put_result_custody_conflict_without_stored", "custody_put_result_custody_superseded_without_stored",
    "custody_put_result_malformed_with_stored", "custody_put_result_not_this_host_with_stored",
    "custody_put_result_read_by_the_station",
}


def check_custody_frames(file, custody, report, context, taken):
    """Unlock custody's `custody_put` and `custody_put_result` (e2e-encryption.md
    "Unlock custody (#234)", "The Station"), under the file's `custody`: read
    by this file's own readers (written here from the design: exact fields, a
    lowercase UUID v4 request_id, an object and a stored that are JSON objects,
    the put's 15 outcomes exactly, stored present for the order's four, absent
    for malformed and not_this_host and never null), as the §11.4 calls are:
    every valid text is the compact RFC 8785 text of its own parse, its fields
    are the text's and the other side refuses it; every object a golden carries
    is one of custody/custody-v1.json's (read as plain JSON: it holds 2^53); a
    text of exactly the bound is read and one byte over and 300,000 bytes are
    too_large; every invalid text is refused with its code; each matching
    verdict is this file's own matcher's (the same request_id, or
    request_id)."""
    with open(context["fixtures"] / "custody" / "custody-v1.json", encoding="utf-8") as f:
        objects = json.load(f)["objects"]
    custody_objects = {}
    for o in objects:
        try:
            custody_objects[compact_ijson(o["object"])] = o["name"]
        except NotStrict:
            pass  # epoch-too-big: 2^53, no I-JSON text (no golden carries it)
    with report.case(file, "custody: fields") as case:
        case.equal(sorted(custody), ["at_the_bound", "calls", "invalid", "matching", "note"], "fields")
    names = set()
    forms = set()
    for call in custody["calls"]:
        name, op, direction = call["name"], call["op"], call["direction"]
        with report.case(file, f"custody call {name}") as case:
            case.check(name not in names and name not in taken and re.fullmatch(r"[a-z0-9_]+", name) is not None, "a name of its own")
            names.add(name)
            wire = call["wire"]
            case.equal(sorted(call), ["direction", "fields", "name", "note", "op", "wire"], "case fields")
            case.equal(direction, "to_station" if op == "custody_put" else "to_host", "its direction")
            case.check(op in ("custody_put", "custody_put_result"), "a custody frame")
            case.check(len(wire.encode()) <= RELAY_MAX_BYTES, "within 262,144 bytes")
            message, code = read_relay(wire, direction)
            case.equal(code, None, "read by its side's reader")
            if message is None:
                continue
            case.equal(message["op"], op, "its op")
            case.equal(compact_ijson(message), wire, "compact RFC 8785 text of its own parse")
            case.equal({k: v for k, v in message.items() if k not in ("type", "op")}, call["fields"], "fields are the text's")
            other = "to_host" if direction == "to_station" else "to_station"
            case.equal(read_relay(wire, other)[1], "wrong_message", "the other side refuses it")
            for key in ("object", "stored"):
                if key in message:
                    case.check(compact_ijson(message[key]) in custody_objects, f"its {key}: an object of custody-v1.json")
            if op == "custody_put":
                forms.add("put")
            else:
                outcome = message["outcome"]
                kind = "order" if outcome in CUSTODY_ORDER_OUTCOMES else "refusal"
                forms.add((kind, "stored" in message))
                if outcome in CUSTODY_NO_SLOT:
                    forms.add(("no slot", outcome))
    with report.case(file, "custody calls: coverage") as case:
        case.equal(
            forms,
            {"put", ("order", True), ("refusal", True), ("refusal", False), ("no slot", "malformed"), ("no slot", "not_this_host")},
            "a put; an order outcome; refusals with and without stored; malformed and not_this_host",
        )
        results = {c["fields"]["outcome"] for c in custody["calls"] if c["op"] == "custody_put_result"}
        case.check(set(CUSTODY_ORDER_OUTCOMES) <= results, "each of the order's four outcomes", f"got {sorted(results)}")

    seen_bound = set()
    with report.case(file, "custody: at the bound") as case:
        for bound in custody["at_the_bound"]:
            name = bound["name"]
            case.equal(sorted(bound), ["accepts", "direction", "name", "note", "op", "wire_fill"], f"{name}: case fields")
            case.check(name not in names and name not in taken, f"{name}: a name of its own")
            fill = bound["wire_fill"]
            wire = fill["prefix"] + fill["fill"] * fill["count"] + fill["suffix"]
            case.equal((len(wire.encode()), fill["bytes"]), (RELAY_MAX_BYTES, RELAY_MAX_BYTES), f"{name}: built to exactly 262,144 bytes")
            message, code = read_relay(wire, bound["direction"])
            case.equal(code, None, f"{name}: read")
            if message is not None:
                accepts = bound["accepts"]
                if bound["op"] == "custody_put":
                    case.equal({"object_bytes": len(compact_ijson(message["object"]).encode())}, accepts, f"{name}: the object kept")
                else:
                    case.equal({"outcome": message["outcome"], "stored_bytes": len(compact_ijson(message["stored"]).encode())}, accepts, f"{name}: the outcome and stored kept")
                other = "to_host" if bound["direction"] == "to_station" else "to_station"
                case.equal(read_relay(wire, other)[1], "wrong_message", f"{name}: the other side refuses it")
            seen_bound.add(bound["op"])
        case.equal(seen_bound, {"custody_put", "custody_put_result"}, "a text at the bound for each frame")

    codes = set()
    seen = set()
    sized = set()
    with report.case(file, "custody: invalid") as case:
        for bad in custody["invalid"]:
            name = bad["name"]
            case.check(name not in seen and name not in names and name not in taken, f"{name}: a name of its own")
            seen.add(name)
            if "wire_fill" in bad:
                fill = bad["wire_fill"]
                wire = fill["prefix"] + fill["fill"] * fill["count"] + fill["suffix"]
                case.equal(len(wire.encode()), fill["bytes"], f"{name}: built to its size")
                sized.add((bad["op"], fill["bytes"]))
            else:
                wire = bad["wire"]
            case.equal(sorted(k for k in bad if k not in ("wire", "wire_fill")), ["code", "name", "op", "reader"], f"{name}: case fields")
            case.check(bad["op"] in ("custody_put", "custody_put_result"), f"{name}: a custody frame")
            case.equal(read_relay(wire, bad["reader"])[1], bad["code"], f"{name}: refused {bad['code']}")
            codes.add(bad["code"])
    with report.case(file, "custody invalid: coverage") as case:
        case.equal(codes, {"too_large", "not_strict", "wrong_message", "unknown_field", "malformed"}, "every refusal code")
        case.equal(sized, {(op, n) for op in ("custody_put", "custody_put_result") for n in (RELAY_MAX_BYTES + 1, 300000)}, "the byte bound refused one byte over and at 300,000, for each frame")
        case.check(CUSTODY_REFUSALS <= seen, "every refused form of a custody frame", f"missing {sorted(CUSTODY_REFUSALS - seen)}")

    verdicts = set()
    for m in custody["matching"]:
        name = m["name"]
        with report.case(file, f"custody matching {name}") as case:
            case.equal(sorted(m), ["calls", "name", "note", "result", "verdicts"], "case fields")
            case.check(name not in names and name not in seen and name not in taken, "a name of its own")
            names.add(name)
            result, code = read_relay(m["result"], "to_host")
            case.equal((code, result and result["op"]), (None, "custody_put_result"), "the result: a custody_put_result")
            case.equal(len(m["calls"]), len(m["verdicts"]), "a verdict for each put")
            for i, (text, verdict) in enumerate(zip(m["calls"], m["verdicts"])):
                put, code = read_relay(text, "to_station")
                case.equal((code, put and put["op"]), (None, "custody_put"), f"put {i}: a custody_put")
                if put is None or result is None:
                    continue
                got = "answers" if result["request_id"] == put["request_id"] else "request_id"
                case.equal(got, verdict, f"put {i}: the verdict")
                verdicts.add(got)
    with report.case(file, "custody matching: coverage") as case:
        case.equal(verdicts, {"answers", "request_id"}, "both verdicts")


# ------------------------------------------------ r9-vectors-mailbox-calls

# host-work-v1 §11.5, "The mailbox calls" (rules 1 to 11), written here from
# the contract: the readers, and a model of the Station's mailbox of its own.
MAILBOX_MAX_BYTES = 512 * 1024  # rule 9: every mailbox_* message, as sent
MAILBOX_TO_STATION = ["mailbox_put", "mailbox_sync", "mailbox_done"]
MAILBOX_TO_HOST = [
    "mailbox_stored", "mailbox_put_refused", "mailbox_sync_result",
    "mailbox_done_result", "mailbox_sync_refused", "mailbox_done_refused",
]
MAILBOX_PUT_CODES = ["quota", "id_reused", "expired", "forbidden"]
MAILBOX_ID_LABEL = "atem-reference-mailbox-id-v1"
# Natives' mailboxes (designs/offline-tasks.md §2): their own ids, quotas
# and a reserve within each limit for objects of at most 4 KiB.
NATIVE_MAILBOX_ID_LABEL = "atem-reference-native-mailbox-id-v1"
NATIVE_RESERVED_OBJECT_BYTES = 4 * 1024
NATIVE_RESERVE_DIVISOR = 16
NATIVE_QUOTAS = {
    "sender": {"objects": 64, "bytes": 16 * 1024 * 1024},
    "receiver": {"objects": 256, "bytes": 64 * 1024 * 1024},
    "account": {"objects": 512, "bytes": 128 * 1024 * 1024},
}
# A put's object, as received, is at most 512 KiB less a page's own fields
# with every number at its largest (rules 4 and 9; Atem's reading): checked
# against the file's max_served_object_bytes, computed here.
UUID_V4_EXAMPLE = "9d2f6c1e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"  # any lowercase UUID v4: they are all 36 characters


def mailbox_object_ok(obj):
    """A put's object: check 1's reading of an envelope or a result, or of a
    native's envelope (exact fields, a sealed part of the right shape), and
    a base64url signature."""
    if not (mail_well_formed(obj) or native_well_formed(obj)):
        return False
    try:
        b64u_decode(obj["sig"])
        return True
    except ValueError:
        return False


def _mb_position(v, key):
    n = _relay_uint(v, key)
    if n < 1:
        raise Refused("malformed")
    return n


def member_text(text, key):
    """The exact text of the top-level member `key`'s value in the JSON
    object `text` (strict already): walked token by token."""
    decoder = json.JSONDecoder()
    i, n = 0, len(text)

    def skip(i):
        while i < n and text[i] in " \t\n\r":
            i += 1
        return i

    i = skip(i) + 1  # past the opening brace
    while True:
        i = skip(i)
        if text[i] == "}":
            return None
        name, i = decoder.raw_decode(text, i)
        i = skip(skip(i) + 1)  # past the colon
        start = i
        _, i = decoder.raw_decode(text, i)
        if name == key:
            return text[start:i]
        i = skip(i)
        if text[i] == ",":
            i += 1


def put_object_bytes(text):
    """A put's object as received: its exact text's UTF-8 bytes."""
    return len(member_text(text, "object").encode("utf-8"))


def _read_mailbox_put(v, text, served):
    _relay_exact(v, ["type", "op", "request_id", "object"])
    rid = _relay_text(v, "request_id")
    if "object" not in v:
        raise Refused("malformed")
    if put_object_bytes(text) > served:
        raise Refused("too_large")  # a page can't carry it at every position
    _relay_uuid4(rid)
    if not mailbox_object_ok(v["object"]):
        raise Refused("malformed")


def _read_mailbox_stored(v):
    _relay_exact(v, ["type", "op", "request_id", "id", "online"])
    _relay_uuid4(_relay_text(v, "request_id"))
    _relay_uuid4(_relay_text(v, "id"))
    if not isinstance(v.get("online"), bool):
        raise Refused("malformed")


def _read_mailbox_put_refused(v):
    _relay_exact(v, ["type", "op", "request_id", "id", "code"])
    _relay_uuid4(_relay_text(v, "request_id"))
    _relay_uuid4(_relay_text(v, "id"))
    if _relay_text(v, "code") not in MAILBOX_PUT_CODES:
        raise Refused("malformed")


def _read_mailbox_sync(v):
    _relay_exact(v, ["type", "op", "request_id", "mailbox_id", "after"])
    _relay_uuid4(_relay_text(v, "request_id"))
    _relay_uuid4(_relay_text(v, "mailbox_id"))
    _relay_uint(v, "after")


def _read_mailbox_sync_result(v):
    _relay_exact(v, ["type", "op", "request_id", "mailbox_id", "after", "head", "through", "objects"])
    items = _relay_array(v, "objects", 1)  # at most one object (rule 11)
    positions = []
    for item in items:
        _relay_exact(item, ["position", "object"])
        positions.append(_mb_position(item, "position"))
        if "object" not in item:
            raise Refused("malformed")  # of any JSON type, but there
    _relay_uuid4(_relay_text(v, "request_id"))
    _relay_uuid4(_relay_text(v, "mailbox_id"))
    after, head, through = (_relay_uint(v, k) for k in ("after", "head", "through"))
    if head < after:
        # The mailbox went back under its id (rule 4): nothing listed,
        # through at the head.
        if through != head or positions:
            raise Refused("malformed")
        return
    if not after <= through <= head:
        raise Refused("malformed")
    previous = after
    for position in positions:
        if position <= previous or position > through:
            raise Refused("malformed")
        previous = position


def _read_mailbox_done(v):
    _relay_exact(v, ["type", "op", "request_id", "mailbox_id", "position"])
    _relay_uuid4(_relay_text(v, "request_id"))
    _relay_uuid4(_relay_text(v, "mailbox_id"))
    _mb_position(v, "position")


def _read_mailbox_refusal(v):
    # The refused call's mailbox_id, optional: echoed only toward a host
    # that announced host.native_mail (Atem's proposal 1, agreed by Astation,
    # #120 7808168877); present, a lowercase UUID v4, never null.
    _relay_exact(v, ["type", "op", "code", "mailbox_id"])
    if _relay_text(v, "code") != "forbidden":
        raise Refused("malformed")
    if "mailbox_id" in v:
        _relay_uuid4(_relay_text(v, "mailbox_id"))


MAILBOX_READERS = {
    "to_station": {
        "mailbox_put": _read_mailbox_put,
        "mailbox_sync": _read_mailbox_sync,
        "mailbox_done": _read_mailbox_done,
    },
    "to_host": {
        "mailbox_stored": _read_mailbox_stored,
        "mailbox_put_refused": _read_mailbox_put_refused,
        "mailbox_sync_result": _read_mailbox_sync_result,
        "mailbox_done_result": _read_mailbox_done,
        "mailbox_sync_refused": _read_mailbox_refusal,
        "mailbox_done_refused": _read_mailbox_refusal,
    },
}


def read_mailbox(text, reader, served):
    """(message, None) if the reader reads `text`, else (None, its code): the
    512 KiB bound before any parse, one strict parse, a mailbox message of
    the reader's direction, then its rules (a put's object, as received, at
    most `served` bytes)."""
    try:
        if len(text.encode("utf-8")) > MAILBOX_MAX_BYTES:
            raise Refused("too_large")
        try:
            value = relay_parse(text)
        except (NotStrict, ValueError, RecursionError):
            raise Refused("not_strict")
        op = value.get("op") if isinstance(value, dict) and value.get("type") == "relay" else None
        reader_for = MAILBOX_READERS[reader].get(op) if isinstance(op, str) else None
        if reader_for is None:
            raise Refused("wrong_message")
        if op == "mailbox_put":
            reader_for(value, text, served)
        else:
            reader_for(value)
        return value, None
    except Refused as refused:
        return None, refused.code


def read_heads_with(text, mailbox, native=False):
    """§11.4's heads (256 KiB), with the calling host's mailbox head read
    only when `mailbox` (rule 6) and its native mailbox head only when
    `native` (designs/offline-tasks.md §2.4): ({mailbox?, native_mailbox?},
    None), or (None, code)."""
    try:
        if len(text.encode("utf-8")) > RELAY_MAX_BYTES:
            raise Refused("too_large")
        try:
            value = relay_parse(text)
        except (NotStrict, ValueError, RecursionError):
            raise Refused("not_strict")
        if not (isinstance(value, dict) and value.get("type") == "relay" and value.get("op") == "heads"):
            raise Refused("wrong_message")
        extra = (["mailbox"] if mailbox else []) + (["native_mailbox"] if native else [])
        _relay_exact(value, ["type", "op", "feeds", "membership"] + extra)
        _read_heads({k: v for k, v in value.items() if k not in ("mailbox", "native_mailbox")})
        accepts = {}
        for key in ("mailbox", "native_mailbox"):
            if key in value:
                m = _relay_exact(value[key], ["mailbox_id", "head"])
                _relay_uuid4(_relay_text(m, "mailbox_id"))
                _relay_uint(m, "head")
                accepts[key] = m
        return accepts, None
    except Refused as refused:
        return None, refused.code


def mailbox_fill(recipe):
    return recipe["prefix"] + recipe["fill"] * recipe["count"] + recipe["suffix"]


def mailbox_id_of(seed, account_id, genesis, host_id, host_trust_gen, n, label=MAILBOX_ID_LABEL):
    """The reference mailbox's minted id: the first 16 bytes of SHA-256 over
    its fields, as a lowercase UUID v4 (a native mailbox's under its own
    label)."""
    b = bytearray(sha256(enc([label, seed, account_id, genesis, host_id, u64(host_trust_gen), u64(n)]))[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


class MailStation:
    """A Station's mailboxes for one device list, written here from §11.5's
    rules: one mailbox per receiving (host, generation), minted by a store,
    positions in store order; puts from a current host with its own objects
    to a current host, times, the key (calling host, id) by object hash,
    quotas per sending host, receiving host and account in objects and in
    bytes as received; pages of one object with a scan boundary over removed
    positions; done and sync from a current host on its own mailbox only;
    expiry by the clock; resets."""

    def __init__(self, data, scenario, keys):
        link = data["link"]
        self.account, self.genesis = link["account_id"], link["genesis_hash"]
        self.seed = unhex(data["seed_hex"])
        self.quotas = scenario["quotas"]
        self.native_quotas = scenario.get("native_quotas", NATIVE_QUOTAS)
        self.hosts = {h["host_id"]: h["host_trust_gen"] for h in scenario["hosts"]}
        self.keys = keys
        self.natives = natives_of(keys, scenario.get("natives", []))
        self.online = []  # the hosts with a link to the Station
        self.max_served = data["max_served_object_bytes"]
        self.lifetime = data["max_lifetime_ms"]
        self.heads_base = relay_parse(data["heads_base"])
        # (kind, host_id, gen) -> {"id", "head", "stored": {position: entry}};
        # kind "host" (host senders') or "native" (natives', §2.1).
        self.boxes = {}
        self.minted = {}
        self.dropped = 0

    def mint(self, key):
        n = self.minted.get(key, 0)
        self.minted[key] = n + 1
        label = NATIVE_MAILBOX_ID_LABEL if key[0] == "native" else MAILBOX_ID_LABEL
        return mailbox_id_of(self.seed, self.account, unhex(self.genesis), key[1], key[2], n, label)

    def box(self, key):
        if key not in self.boxes:
            self.boxes[key] = {"id": self.mint(key), "head": 0, "stored": {}}
        return self.boxes[key]

    def expire(self, now):
        for b in self.boxes.values():
            b["stored"] = {p: e for p, e in b["stored"].items() if e["expires_at"] > now}

    def usage(self, kind, keep):
        entries = [e for k, b in self.boxes.items() if k[0] == kind for e in b["stored"].values() if keep(k, e)]
        return len(entries), sum(e["bytes"] for e in entries)

    def over(self, used, quota, size):
        return used[0] + 1 > quota["objects"] or used[1] + size > quota["bytes"]

    def call(self, caller, text, now):
        self.expire(now)
        value, code = read_mailbox(text, "to_station", self.max_served)
        if code:
            self.dropped += 1
            return {"outcome": "dropped", "why": code}, None
        op = value["op"]
        if op == "mailbox_put":
            return self.put(caller, value, put_object_bytes(text), now)
        host = (caller["host_id"], caller["host_trust_gen"])
        # Only a current host, and only one of its own two mailboxes (rule
        # 1; designs/offline-tasks.md §2.4).
        own = None
        if self.hosts.get(host[0]) == host[1]:
            for kind in ("host", "native"):
                b = self.boxes.get((kind,) + host)
                if b is not None and b["id"] == value["mailbox_id"]:
                    own = b
        if own is None:
            refusal = op + "_refused"
            return {"outcome": "refused", "op": refusal}, compact_ijson({"type": "relay", "op": refusal, "code": "forbidden"})
        if op == "mailbox_done":
            removed = own["stored"].pop(value["position"], None) is not None
            answer = {k: value[k] for k in ("request_id", "mailbox_id", "position")}
            return {"outcome": "done", "removed": removed}, compact_ijson(dict(answer, type="relay", op="mailbox_done_result"))
        after, head = value["after"], own["head"]
        page = {"type": "relay", "op": "mailbox_sync_result", "request_id": value["request_id"], "mailbox_id": value["mailbox_id"], "after": after, "head": head}
        later = sorted(p for p in own["stored"] if p > after)
        if after > head:
            outcome, through, objects = {"outcome": "page", "through": head, "reset": True}, head, []
        elif later:
            through = later[1] - 1 if len(later) > 1 else head
            objects = [{"position": later[0], "object": own["stored"][later[0]]["object"]}]
            outcome = {"outcome": "page", "through": through, "reset": False, "position": later[0]}
        else:
            outcome, through, objects = {"outcome": "page", "through": head, "reset": False}, head, []
        return outcome, compact_ijson(dict(page, through=through, objects=objects))

    def put(self, caller, value, size, now):
        """`size`: the object's bytes as received, what it is charged."""
        obj, rid = value["object"], value["request_id"]
        body = obj["body"]

        def answer(op, **more):
            return compact_ijson(dict({"type": "relay", "op": op, "request_id": rid, "id": body["id"]}, **more))

        def refuse(code):
            return {"outcome": "put_refused", "code": code}, answer("mailbox_put_refused", code=code)

        # A native's object on a host link: never a host's (§2.1).
        if body["type"] == NATIVE_TYPE:
            return refuse("forbidden")
        sender, recipient = body["sender"], body["recipient"]
        if (
            self.hosts.get(caller["host_id"]) != caller["host_trust_gen"]
            or sender["host_id"] != caller["host_id"]
            or (body["account_id"], body["genesis_hash"]) != (self.account, self.genesis)
            or self.hosts.get(recipient["host_id"]) != recipient["host_trust_gen"]
        ):
            return refuse("forbidden")
        created, expires = body["created_at"], body["expires_at"]
        if now >= expires or expires <= created or expires - created > self.lifetime:
            return refuse("expired")
        rkey = ("host", recipient["host_id"], recipient["host_trust_gen"])
        quotas = self.quotas
        return self.store(rkey, caller["host_id"], obj, size, quotas, refuse, answer, lambda q, n: q)

    def store(self, rkey, sender, obj, size, quotas, refuse, answer, room):
        """The key (sender, id) in the recipient's mailbox, the quotas (each
        limit's `room` for an object of `size`), then stored."""
        body = obj["body"]
        object_hash = mail_evidence(obj)
        online = rkey[1] in self.online
        held = self.boxes.get(rkey, {"stored": {}})["stored"]  # only a store mints a mailbox
        for position, e in held.items():
            if (e["sender"], e["id"]) == (sender, body["id"]):
                if e["object_hash"] == object_hash:
                    return {"outcome": "already_stored", "position": position}, answer("mailbox_stored", online=online)
                return refuse("id_reused")
        kind = rkey[0]
        if (
            self.over(self.usage(kind, lambda k, e: e["sender"] == sender), room(quotas["sender"], size), size)
            or self.over(self.usage(kind, lambda k, e: k == rkey), room(quotas["receiver"], size), size)
            or self.over(self.usage(kind, lambda k, e: True), room(quotas["account"], size), size)
        ):
            return refuse("quota")
        box = self.box(rkey)
        box["head"] += 1
        box["stored"][box["head"]] = {
            "position": box["head"], "sender": sender, "id": body["id"],
            "object_hash": object_hash, "bytes": size, "expires_at": body["expires_at"], "object": obj,
        }
        return {"outcome": "stored", "position": box["head"]}, answer("mailbox_stored", online=online)

    def native_put(self, text, now):
        """A phone's put over its carrier (§2.2): the shared reader, then
        native_put_refusal on the Station's natives and hosts, then the key
        (device_id, id) in the recipient's native mailbox and natives'
        quotas, each keeping its reserve."""
        self.expire(now)
        value, code = read_mailbox(text, "to_station", self.max_served)
        if code is None and value["op"] != "mailbox_put":
            code = "wrong_message"
        if code:
            self.dropped += 1
            return {"outcome": "dropped", "why": code}, None
        obj, rid = value["object"], value["request_id"]
        body = obj["body"]

        def answer(op, **more):
            return compact_ijson(dict({"type": "relay", "op": op, "request_id": rid, "id": body["id"]}, **more))

        def refuse(code):
            return {"outcome": "put_refused", "code": code}, answer("mailbox_put_refused", code=code)

        refusal = native_put_refusal(obj, (self.account, self.genesis), self.hosts, self.natives, now, self.lifetime)
        if refusal:
            return refuse(refusal)
        r = body["recipient"]
        rkey = ("native", r["host_id"], r["host_trust_gen"])
        size = put_object_bytes(text)
        return self.store(rkey, body["sender"]["device_id"], obj, size, self.native_quotas, refuse, answer, native_room)

    def heads(self, caller, host_senders, now, native_mail=False):
        self.expire(now)
        message = dict(self.heads_base)
        outcome = {"outcome": "heads"}
        host = (caller["host_id"], caller["host_trust_gen"])
        for kind, key, announced in (("host", "mailbox", host_senders), ("native", "native_mailbox", native_mail)):
            if announced:
                box = self.box((kind,) + host)
                message[key] = outcome[key] = {"mailbox_id": box["id"], "head": box["head"]}
        return outcome, compact_ijson(message)

    def reset(self, host_id, gen, how, kind="host"):
        box = self.boxes[(kind, host_id, gen)]
        if how == "new_mailbox":
            self.boxes[(kind, host_id, gen)] = {"id": self.mint((kind, host_id, gen)), "head": 0, "stored": {}}
        else:
            back = how["head_back"]
            assert back < box["head"], "a head below the mailbox's"
            box["stored"] = {p: e for p, e in box["stored"].items() if p <= back}
            box["head"] = back

    def state(self):
        def listed(kind):
            return [
                {
                    "host_id": k[1], "host_trust_gen": k[2], "mailbox_id": b["id"], "head": b["head"],
                    "stored": [{f: e[f] for f in ("position", "sender", "id", "object_hash", "bytes", "expires_at")} for _, e in sorted(b["stored"].items())],
                }
                for k, b in sorted(self.boxes.items())
                if k[0] == kind
            ]

        state = {"dropped": self.dropped, "mailboxes": listed("host")}
        if listed("native"):
            state["native_mailboxes"] = listed("native")
        return state


def native_room(quota, size):
    """The part of a natives' limit an object of `size` (as received) may
    use (§2.3): all of it for one of at most 4 KiB; for a larger one, the
    limit less its reserve, objects // 16 objects and that many x 4 KiB of
    bytes."""
    if size <= NATIVE_RESERVED_OBJECT_BYTES:
        return quota
    reserve = quota["objects"] // NATIVE_RESERVE_DIVISOR
    return {"objects": quota["objects"] - reserve, "bytes": max(0, quota["bytes"] - reserve * NATIVE_RESERVED_OBJECT_BYTES)}


def natives_of(keys, devices):
    """The Station's natives holding control: each device's auth key."""
    return {d: (keys.keys[d]["auth"]["alg"], keys.public(d, "auth")) for d in devices}


def native_put_refusal(obj, account, hosts, natives, now, lifetime):
    """§2.2's checks of a phone's put, written here: forbidden unless a
    native's object of this account, from a native that may put whose key
    signed it, intact, to a current host at that generation; then expired
    (its times, or created more than 60 s ahead of the Station's clock).
    None when it passes."""
    body = obj["body"]
    if body.get("type") != NATIVE_TYPE:
        return "forbidden"
    key = natives.get(body["sender"]["device_id"])
    signed = key is not None and verify(key[0], key[1], b64u_decode(obj["sig"]), native_signing_input(body))
    intact = sha256(enc([b64u_decode(obj["enc"]), b64u_decode(obj["ct"])])).hex() == body["sealed_hash"]
    r = body["recipient"]
    if (body["account_id"], body["genesis_hash"]) != account or not signed or not intact or hosts.get(r["host_id"]) != r["host_trust_gen"]:
        return "forbidden"
    created, expires = body["created_at"], body["expires_at"]
    if now >= expires or expires <= created or expires - created > lifetime:
        return "expired"
    # Review of row 2, L2: no far-future object holds a quota.
    if created > now + MAX_CREATED_AHEAD_MS:
        return "expired"
    return None


def check_mailbox_calls(file, data, report, context):
    """The mailbox calls (host-work-v1 §11.5): the bounds and the reference
    model's constants; each object's shape, signature, object_hash and
    encoded size; the object_hash known answers; every valid text strict,
    compact in RFC 8785 order, read as its direction says to its fields and
    refused by the other; every invalid text refused with its code; heads'
    mailbox head with and without host.senders; and every scenario run
    against a model of the Station's mailbox written here, each outcome,
    answer and state."""
    keys = context["keys"]
    with report.case(file, "constants") as case:
        case.equal((data["max_message_bytes"], data["max_heads_bytes"], data["max_lifetime_ms"]), (MAILBOX_MAX_BYTES, RELAY_MAX_BYTES, MAX_LIFETIME_MS), "512 KiB, heads 256 KiB, 24 hours")
        largest = 2**53 - 1
        page = {"type": "relay", "op": "mailbox_sync_result", "request_id": UUID_V4_EXAMPLE, "mailbox_id": UUID_V4_EXAMPLE, "after": largest - 1, "head": largest, "through": largest, "objects": [{"position": largest, "object": {}}]}
        wrapper = len(compact_ijson(page)) - 2
        served = MAILBOX_MAX_BYTES - wrapper
        case.equal(data["max_served_object_bytes"], served, "the largest object a page carries at every position")
        low = dict(page, after=0, head=1, through=1, objects=[{"position": 1, "object": {}}])
        case.equal(MAILBOX_MAX_BYTES - (len(compact_ijson(low)) - 2), 524_073, "a page at position 1 would carry more: the bound is position-independent")
        case.equal(data["link"]["genesis_hash"], context["genesis_hash"].hex(), "log L's account root")

    hashes = {}
    for v in data["objects"]:
        with report.case(file, f"object {v['label']}") as case:
            obj = v["object"]
            case.check(mailbox_object_ok(obj), "a mailbox object (check 1)")
            body = obj["body"]
            signer = body["sender"]["host_id"]
            case.check(verify("ed25519", keys.public(signer, "host_key"), b64u_decode(obj["sig"]), mail_signing_input(body)), f"signed by {signer}'s host key")
            case.equal(v["object_hash"], mail_evidence(obj), "object_hash")
            case.equal(v["bytes"], len(compact_ijson(obj).encode()), "its compact JSON's length")
            hashes[v["label"]] = v["object_hash"]

    native_hashes = {}
    for v in data["native_objects"]:
        with report.case(file, f"native object {v['label']}") as case:
            obj = v["object"]
            case.check(native_well_formed(obj), "a native's envelope (check 1)")
            name, part = v["signed_with"].split("/")
            alg = keys.keys[name][part]["alg"]
            case.check(verify(alg, keys.public(name, part), b64u_decode(obj["sig"]), native_signing_input(obj["body"])), f"{alg} signature by {v['signed_with']}")
            case.equal(v["object_hash"], mail_evidence(obj), "object_hash")
            case.equal(v["bytes"], len(compact_ijson(obj).encode()), "its compact JSON's length")
            native_hashes[v["label"]] = v["object_hash"]
    with report.case(file, "natives' quotas and reserve") as case:
        case.equal(data["native_quotas"], NATIVE_QUOTAS, "natives' starting figures (offline-tasks.md §2.3)")
        case.equal(data["native_reserve"], {"reserved_object_bytes": NATIVE_RESERVED_OBJECT_BYTES, "divisor": NATIVE_RESERVE_DIVISOR}, "1/16, objects of at most 4 KiB")
        case.equal(data["native_mailbox_id_label"], NATIVE_MAILBOX_ID_LABEL, "the native mailbox id's label")
        sizes = {v["label"]: v["bytes"] for v in data["native_objects"]}
        case.check(sizes["n1"] <= NATIVE_RESERVED_OBJECT_BYTES < sizes["big1"], f"a small object ({sizes['n1']}) and a large one ({sizes['big1']}) on either side of 4 KiB")
        case.equal((sizes["stop_4096"], sizes["stop_4097"]), (4096, 4097), "the stops at the line")
        # Review of row 2: each big one, opened with its host's key, is a task
        # padded over 4 KiB. A small one's plaintext is only its size.
        objects = {v["label"]: v["object"] for v in data["native_objects"]}
        for label, v in objects.items():
            if not label.startswith("big"):
                continue
            body = v["body"]
            to = "host-a-enc-1" if body["recipient"]["host_id"] == "host-a" else "host-b-enc-1"
            plain = json.loads(hpke_open(unhex(keys.keys[to]["enc"]["secret_hex"]), b64u_decode(v["enc"]), b64u_decode(v["ct"]), native_seal_info(body)))
            case.check(plain["kind"] == "task" and set(plain.get("pad", "x")) == {" "} and sizes[label] > NATIVE_RESERVED_OBJECT_BYTES, f"{label}: a task padded over 4 KiB")

    for v in data["object_hash"]:
        with report.case(file, f"object_hash {v['name']}") as case:
            obj = relay_parse(v["object_text"])
            case.check(mailbox_object_ok(obj), "a mailbox object")
            case.equal(v["object_hash"], mail_evidence(obj), "SHA-256(enc([jcs(body), sig, enc, ct]))")
    with report.case(file, "object_hash: the same object serialized again") as case:
        by_name = {v["name"]: v for v in data["object_hash"]}
        again = by_name["o1_serialized_again"]
        case.check(again["object_text"] != compact_ijson(relay_parse(again["object_text"])), "not its compact form")
        case.equal(again["object_hash"], hashes["o1"], "o1's object_hash")
        case.check(len({hashes["o1"], hashes["o1_other"], hashes["o1_resigned"]}) == 3, "another sealed part, another body: other objects")

    ops = set()
    for v in data["calls"]:
        with report.case(file, f"call {v['name']}") as case:
            value, code = read_mailbox(v["wire"], v["direction"], served)
            case.equal(code, None, f"read {v['direction']}")
            if value is None:
                continue
            case.equal(compact_ijson(value), v["wire"], "compact, keys in RFC 8785 order")
            case.equal({k: x for k, x in value.items() if k not in ("type", "op")}, v["fields"], "its fields")
            case.equal(value["op"], v["op"], "op")
            other = "to_host" if v["direction"] == "to_station" else "to_station"
            case.equal(read_mailbox(v["wire"], other, served)[1], "wrong_message", "the other direction refuses it")
            ops.add(v["op"])
    with report.case(file, "calls coverage") as case:
        case.equal(sorted(ops), sorted(MAILBOX_TO_STATION + MAILBOX_TO_HOST), "every call and answer")
        codes = sorted(v["fields"]["code"] for v in data["calls"] if v["op"] == "mailbox_put_refused")
        case.equal(codes, sorted(MAILBOX_PUT_CODES), "every put refusal's code")

    for v in data["invalid"]:
        with report.case(file, f"invalid {v['name']}") as case:
            case.equal(read_mailbox(v["wire"], v["reader"], served)[1], v["code"], f"refused by {v['reader']}")
    for v in data["bounds"]:
        with report.case(file, f"bound {v['name']}") as case:
            text = mailbox_fill(v["wire_fill"])
            case.equal(len(text.encode()), v["wire_fill"]["bytes"], "its length")
            case.equal(read_mailbox(text, v["reader"], served)[1], v.get("code"), "read" if "accepts" in v else "refused")
            if v["op"] == "mailbox_put" and len(text.encode()) <= MAILBOX_MAX_BYTES:
                object_bytes = put_object_bytes(text)
                case.check((object_bytes <= served) == ("accepts" in v), f"its object, {object_bytes} bytes as received, against the served bound")
    with report.case(file, "bounds coverage") as case:
        sizes = {v["name"]: v["wire_fill"]["bytes"] for v in data["bounds"]}
        case.equal((sizes["put_at_the_bound"], sizes["put_over_the_bound"]), (MAILBOX_MAX_BYTES, MAILBOX_MAX_BYTES + 1), "at and a byte over 512 KiB")
        objects = {v["name"]: put_object_bytes(mailbox_fill(v["wire_fill"])) for v in data["bounds"] if v["op"] == "mailbox_put" and v["wire_fill"]["bytes"] <= MAILBOX_MAX_BYTES}
        case.equal(
            (objects["put_at_the_bound"], objects["put_object_over_what_a_page_carries"], objects["put_object_spaced_over_what_a_page_carries"]),
            (served, served + 1, served + 1),
            "objects at and a byte over the served bound, as received",
        )
        spaced = relay_parse(mailbox_fill(next(v for v in data["bounds"] if v["name"] == "put_object_spaced_over_what_a_page_carries")["wire_fill"]))
        case.check(len(compact_ijson(spaced["object"]).encode()) <= served, "the spaced object is under the bound compact")

    for v in data["heads"]:
        with report.case(file, f"heads {v['name']}") as case:
            text = mailbox_fill(v["wire_fill"]) if "wire_fill" in v else v["wire"]
            got, code = read_heads_with(text, v["reader"] in ("mailbox", "both"), v["reader"] in ("native_mail", "both"))
            if "code" in v:
                case.equal(code, v["code"], f"refused by the {v['reader']} reader")
            else:
                case.equal((got, code), (v["accepts"], None), f"read by the {v['reader']} reader")
    with report.case(file, "heads coverage") as case:
        sizes = [len(mailbox_fill(v["wire_fill"]).encode()) for v in data["heads"] if "wire_fill" in v]
        case.equal(sorted(sizes), [RELAY_MAX_BYTES, RELAY_MAX_BYTES + 1], "heads at and over its 256 KiB bound")

    outcomes = set()
    for scenario in data["scenarios"]:
        with report.case(file, f"scenario {scenario['name']}") as case:
            station = MailStation(data, scenario, keys)
            for n, event in enumerate(scenario["events"]):
                kind = event["event"]
                got = answer = None
                if kind == "call":
                    text = event["call"] if "call" in event else mailbox_fill(event["call_fill"])
                    got, answer = station.call(event["caller"], text, event["at"])
                elif kind == "native_put":
                    got, answer = station.native_put(event["call"], event["at"])
                elif kind == "natives":
                    station.natives = natives_of(keys, event["natives"])
                elif kind == "heads":
                    got, answer = station.heads(event["caller"], event["host_senders"], event["at"], event.get("native_mail", False))
                elif kind == "reset":
                    station.reset(event["host_id"], event["host_trust_gen"], event["reset"], event.get("kind", "host"))
                elif kind == "hosts":
                    station.hosts = {h["host_id"]: h["host_trust_gen"] for h in event["hosts"]}
                elif kind == "links":
                    station.online = event["online"]
                elif kind == "tick":
                    station.expire(event["at"])
                else:
                    case.fail(f"event {n}: no event {kind}")
                if got is not None:
                    case.equal(got, event["expect"], f"event {n} outcome")
                    case.equal(answer, event.get("answer"), f"event {n} answer")
                    outcomes.add(" ".join(str(got.get(k)) for k in ("outcome", "code", "why", "op") if k in got) + (" reset" if got.get("reset") else ""))
                case.equal(station.state(), event["state"], f"event {n} state")
            case.done.append(f"{len(scenario['events'])} events")
    with report.case(file, "scenarios coverage") as case:
        want = {
            "stored", "already_stored", "put_refused quota", "put_refused id_reused", "put_refused expired",
            "put_refused forbidden", "dropped not_strict", "dropped malformed", "dropped wrong_message",
            "dropped too_large", "page", "page reset", "done",
            "refused mailbox_sync_refused", "refused mailbox_done_refused", "heads",
        }
        case.check(want <= outcomes, "every outcome", f"missing {sorted(want - outcomes)}")
        kinds = {e["event"] for sc in data["scenarios"] for e in sc["events"]}
        case.check({"native_put", "natives"} <= kinds, "natives' puts and the Station's natives moving")

    # The Station's check of a phone's put on its own copy of the device
    # list (offline-tasks.md §2.2), the list replayed from log L and
    # r9-vectors-native-envelope's entries.
    native_entries = context["native_entries"]
    log_l = context["membership_log"]["log"]
    account_id, genesis = data["link"]["account_id"], data["link"]["genesis_hash"]
    checks = set()
    for v in data["put_checks"]:
        with report.case(file, f"put check {v['label']}") as case:
            lst = NativeList(account_id, genesis, log_l + [native_entries[label] for label in v["chain"]])
            natives = {
                d: (m["alg"], m["pub"])
                for d, m in lst.members.items()
                if m["native"] and m["status"] == "active" and m["control"]
            }
            hosts = {h: x["gen"] for h, x in lst.hosts.items() if not x["removed"]}
            value, code = read_mailbox(v["call"], "to_station", served)
            if code is None and value["op"] != "mailbox_put":
                code = "wrong_message"
            if code:
                got = {"verdict": "unread", "code": code}
            else:
                obj = value["object"]
                refusal = native_put_refusal(obj, (account_id, genesis), hosts, natives, v["now"], MAX_LIFETIME_MS)
                if refusal:
                    got = {"verdict": "refused", "code": refusal}
                else:
                    body = obj["body"]
                    got = {
                        "verdict": "passed", "device_id": body["sender"]["device_id"], "id": body["id"],
                        "recipient": {"host_id": body["recipient"]["host_id"], "host_trust_gen": body["recipient"]["host_trust_gen"]},
                    }
            case.equal(got, v["expect"], f"on L + {len(v['chain'])}: {got['verdict']} {got.get('code', '')}")
            checks.add(f"{got['verdict']} {got.get('code', '')}".strip())
    with report.case(file, "put checks coverage") as case:
        case.check({"passed", "refused forbidden", "refused expired", "unread not_strict"} <= checks, f"{sorted(checks)}")


# ------------------------------------------------- r9-vectors-host-route

# The host route proof (session-v1 R9.7b): its body `type` and signing label.
ROUTE_BODY_TYPE = "atem-host-route"
ROUTE_LABEL = "atem-host-route-v1"
ROUTE_BODY_FIELDS = {"type", "v", "account_id", "genesis_hash", "host_id", "atem_id", "room", "nonce", "head"}


def check_host_route(file, data, report, context):
    """Recomputes every valid proof's jcs and signing input and verifies its
    signature with the host's key at the verifier's head (log L's add_host,
    then the case's `chain`)."""
    mlog = context["membership_log"]
    extra = {e["label"]: e["entry"]["body"] for e in data["entries"]}
    challenge = data["challenge"]

    def host_key(host_id, chain):
        key = None
        bodies = [v["entry"]["body"] for v in mlog["log"]] + [extra[label] for label in chain]
        for body in bodies:
            if body["action"] == "add_host" and body["host"]["host_id"] == host_id:
                key = b64u_decode(body["host"]["host_key"]["pub"])
            elif body["action"] == "remove_host" and body["host_id"] == host_id:
                key = None
        return key

    def signed(body, label, sig, key):
        return key is not None and verify("ed25519", key, sig, enc([label, jcs(body)]))

    def check_valid(case, vector):
        proof = vector["message"]["proof"]
        body, sig = proof["body"], b64u_decode(proof["sig"])
        body_type, label = ROUTE_BODY_TYPE, ROUTE_LABEL
        case.equal(sorted(vector["message"]), ["op", "proof", "type", "v"], "message fields")
        case.equal((vector["message"]["type"], vector["message"]["op"], vector["message"]["v"]), ("relay", "host_route", 1), "a host_route relay message")
        case.equal(set(body), ROUTE_BODY_FIELDS, "the body's fields")
        case.equal((body["type"], body["v"]), (body_type, 1), "type and v")
        case.equal((body["nonce"], body["room"], body["atem_id"]), (challenge["message"]["nonce"], challenge["room"], challenge["atem_id"]), "the challenge's nonce and room, the relay's atem_id")
        case.equal(body["genesis_hash"], context["genesis_hash"].hex(), "log L's genesis")
        text = jcs(body)
        case.equal(text, vector["jcs"], "jcs")
        case.equal(enc([label, text]).hex(), vector["signing_input_hex"], "signing input")
        key = host_key(body["host_id"], vector["chain"])
        case.check(signed(body, label, sig, key), f"signature by {context['keys'].name_of(key)} over {label}")

    for vector in data["valid"]:
        with report.case(file, f"valid {vector['label']}") as case:
            check_valid(case, vector)
    check_removed_routes(file, data, report, context)
    check_route_replies(file, data, report)


def route_proof_body_ok(proof):
    """Whether `proof` is exactly a route proof's `{body, sig}` (R9.7b): the
    body's nine fields, its type and v, ids of 1 to 256 bytes, a 64-hex
    genesis hash, a 32-byte nonce and a head `{seq >= 1, hash}`."""
    def is_id(value):
        return isinstance(value, str) and 1 <= len(value.encode("utf-8")) <= 256

    def is_hash(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    if not isinstance(proof, dict) or set(proof) != {"body", "sig"} or not isinstance(proof["sig"], str):
        return False
    body = proof["body"]
    if not isinstance(body, dict) or set(body) != ROUTE_BODY_FIELDS:
        return False
    if body["type"] != ROUTE_BODY_TYPE or type(body["v"]) is not int or body["v"] != 1:
        return False
    if not all(is_id(body[field]) for field in ("account_id", "host_id", "atem_id", "room")):
        return False
    if not is_hash(body["genesis_hash"]):
        return False
    try:
        if len(b64u_decode(body["nonce"])) != 32:
            return False
        b64u_decode(proof["sig"])
    except ValueError:
        return False
    head = body["head"]
    return (
        isinstance(head, dict) and set(head) == {"seq", "hash"}
        and type(head["seq"]) is int and head["seq"] >= 1 and is_hash(head["hash"])
    )


def removed_route_verdict(bodies, proof, nonce, room, atem_id):
    """A removed host's proof (designs/groups.md section 10), judged from
    the contract against the verifier's list `bodies` (never frozen here)
    and its own challenge: ("ok", host_id, host_trust_gen, removed_at_seq)
    or ("refused", code). The route proof's checks in R9.7b's order with
    its codes, except the host: it must be one the list removed and hasn't
    added again, and the signature must be by the key of its newest
    add_host before that removal."""
    if not route_proof_body_ok(proof):
        return ("refused", "malformed")
    body = proof["body"]
    genesis = sha256(enc(["atem-membership-hash-v1", jcs(bodies[0])])).hex()
    if body["account_id"] != bodies[0]["account_id"] or body["genesis_hash"] != genesis:
        return ("refused", "wrong_account")
    # The host's standing at the verifier's head: its newest add_host, and
    # the remove_host after it, if any.
    added, removed_at = None, None
    for entry in bodies:
        if entry["action"] == "add_host" and entry["host"]["host_id"] == body["host_id"]:
            added, removed_at = entry["host"], None
        elif entry["action"] == "remove_host" and entry["host_id"] == body["host_id"] and added is not None:
            removed_at = entry["seq"]
    if added is None or removed_at is None:
        return ("refused", "unknown_host")
    key = added["host_key"]
    if not verify(key["alg"], b64u_decode(key["pub"]), b64u_decode(proof["sig"]), enc([ROUTE_LABEL, jcs(body)])):
        return ("refused", "bad_signature")
    head = body["head"]
    if head["seq"] > len(bodies):
        return ("refused", "stale_log")
    if sha256(enc(["atem-membership-hash-v1", jcs(bodies[head["seq"] - 1])])).hex() != head["hash"]:
        return ("refused", "fork")
    if body["nonce"] != nonce:
        return ("refused", "nonce_mismatch")
    if body["room"] != room:
        return ("refused", "room_mismatch")
    if body["atem_id"] != atem_id:
        return ("refused", "atem_id_mismatch")
    return ("ok", body["host_id"], added["host_trust_gen"], removed_at)


def check_removed_routes(file, data, report, context):
    """The `removed` section: the two entries it chains on (their place,
    hash and dev-mac's signature), and every case's verdict derived by
    `removed_route_verdict` from the list its `chain` names, the file's
    challenge and the relay's atem_id."""
    mlog = context["membership_log"]
    extra = {e["label"]: e for e in data["entries"]}
    log_l = [v["entry"]["body"] for v in mlog["log"]]
    challenge = data["challenge"]
    removed = data["removed"]

    def bodies(chain):
        return log_l + [extra[label]["entry"]["body"] for label in chain]

    chains = {tuple(v["chain"]) for v in removed["valid"] + removed["invalid"]}
    with report.case(file, "removed: the chains") as case:
        dev_mac = next(
            body["member"]["auth_key"] for body in log_l
            if body["action"] in ("genesis", "add") and body["member"]["device_id"] == "dev-mac"
        )
        for chain in sorted(chains):
            base = list(log_l)
            for label in chain:
                e = extra[label]
                body = e["entry"]["body"]
                case.equal(body["prev_hash"], sha256(enc(["atem-membership-hash-v1", jcs(base[-1])])).hex(), f"{label} chains on {list(chain)}")
                case.equal(body["seq"], len(base) + 1, f"{label} seq")
                case.equal(sha256(enc(["atem-membership-hash-v1", jcs(body)])).hex(), e["entry_hash"], f"{label} entry_hash")
                case.equal(body["signer"], "dev-mac", f"{label} signer")
                case.check(
                    verify(dev_mac["alg"], b64u_decode(dev_mac["pub"]), b64u_decode(e["entry"]["sig"]), enc(["atem-membership-entry-v1", jcs(body)])),
                    f"{label} signed by dev-mac",
                )
                base.append(body)

    def verdict(vector):
        return removed_route_verdict(
            bodies(vector["chain"]), vector["message"]["proof"],
            challenge["message"]["nonce"], challenge["room"], challenge["atem_id"],
        )

    for vector in removed["valid"]:
        with report.case(file, f"removed valid {vector['label']}") as case:
            expect = vector["expect"]
            case.equal(sorted(expect), ["host_id", "host_trust_gen", "removed_at_seq"], "expect's fields")
            case.equal(verdict(vector), ("ok", expect["host_id"], expect["host_trust_gen"], expect["removed_at_seq"]), "the verdict")
            removing = bodies(vector["chain"])[expect["removed_at_seq"] - 1]
            case.equal((removing["action"], removing.get("host_id")), ("remove_host", expect["host_id"]), "the removing entry")
    for vector in removed["invalid"]:
        with report.case(file, f"removed invalid {vector['label']}") as case:
            case.equal(verdict(vector), ("refused", vector["code"]), "the verdict")
    with report.case(file, "removed: coverage") as case:
        codes = {v["code"] for v in removed["invalid"]}
        case.equal(codes, set(ROUTE_REFUSAL_CODES) - {"frozen"}, "every code but frozen (a verifier's own state)")
        unknown = [v for v in removed["invalid"] if v["code"] == "unknown_host"]

        def standing(vector):
            host_id = vector["message"]["proof"]["body"]["host_id"]
            adds = [b for b in bodies(vector["chain"]) if b["action"] == "add_host" and b["host"]["host_id"] == host_id]
            return "never" if not adds else "current"

        case.equal({standing(v) for v in unknown}, {"never", "current"}, "unknown_host: a current host and one never added")
        case.check(any(len(v["chain"]) == 0 for v in unknown), "a current host on log L alone")
        gens = {v["expect"]["host_trust_gen"] for v in removed["valid"]}
        case.check(len(gens) >= 2, "removed at two trust generations")


# The relay's verdicts on a proof (R9.7b) and the Station's notice on an open
# host link (the delegated host-work design III.5), read here from the
# contract: a verifier code alone, or the Station's `service_suspended` with
# a required `text` (1 to 256 bytes of UTF-8, nonblank, no character of
# General Category Cc, Cf, Zl or Zp; Atem's proposal, #120 7207832274,
# agreed with Astation, #120 7212501350 and 7213560895).
ROUTE_REFUSAL_CODES = [
    "malformed", "frozen", "wrong_account", "unknown_host", "bad_signature",
    "stale_log", "fork", "nonce_mismatch", "room_mismatch", "atem_id_mismatch",
]
STATION_ROUTE_REFUSALS = ["service_suspended"]
ROUTE_MESSAGE_MAX = 16 * 1024
SERVICE_TEXT_MAX = 256
SERVICE_NOTICE_MAX = 1024
HOST_FEATURES_MAX = 1024


def service_text_ok(text):
    """A Station's text a host shows: 1-256 bytes of UTF-8, nonblank
    (something besides White_Space, WHITE_SPACE above: Astation's item 3,
    #120 7213560895), no Cc, Cf, Zl (U+2028) or Zp (U+2029) character."""
    return (
        isinstance(text, str)
        and 1 <= len(text.encode("utf-8")) <= SERVICE_TEXT_MAX
        and any(c not in WHITE_SPACE for c in text)
        and not any(is_control(c) or is_format(c) or c in "\u2028\u2029" for c in text)
    )


def relay_object(text, op, bound):
    """A strict relay message of `op` (type relay, v 1) within `bound`
    bytes; raises Refused with the shared core's codes (too_large,
    not_strict_json, malformed)."""
    if len(text.encode("utf-8")) > bound:
        raise Refused("too_large")
    try:
        o = relay_parse(text)
    except ValueError:
        raise Refused("not_strict_json")
    if not isinstance(o, dict) or o.get("type") != "relay" or o.get("op") != op:
        raise Refused("malformed")
    if type(o.get("v")) is not int or o["v"] != 1:
        raise Refused("malformed")
    return o


def route_reply(text):
    """host_route_ok or host_route_refused, exactly: ("ok", host_id, head),
    ("refused", code) or ("suspended", text); raises Refused("malformed")
    (R9.7b: every bad reply is malformed)."""
    try:
        value = json.loads(text)
    except ValueError:
        raise Refused("malformed")
    if not isinstance(value, dict):
        raise Refused("malformed")
    op = value.get("op")
    try:
        o = relay_object(text, op, ROUTE_MESSAGE_MAX)
    except Refused:
        raise Refused("malformed")
    if op == "host_route_ok":
        head = o.get("head")
        ok = (
            set(o) == {"type", "op", "v", "host_id", "head"}
            and isinstance(o["host_id"], str) and 1 <= len(o["host_id"].encode()) <= 256
            and isinstance(head, dict) and set(head) == {"seq", "hash"}
            and type(head["seq"]) is int and head["seq"] >= 1
            and isinstance(head["hash"], str) and re.fullmatch(r"[0-9a-f]{64}", head["hash"]) is not None
        )
        if not ok:
            raise Refused("malformed")
        return ("ok", o["host_id"], head)
    if op != "host_route_refused":
        raise Refused("malformed")
    code = o.get("code")
    if code in ROUTE_REFUSAL_CODES:
        if set(o) != {"type", "op", "v", "code"}:
            raise Refused("malformed")
        return ("refused", code)
    if code in STATION_ROUTE_REFUSALS:
        if set(o) != {"type", "op", "v", "code", "text"} or not service_text_ok(o["text"]):
            raise Refused("malformed")
        return ("suspended", o["text"])
    raise Refused("malformed")


def service_notice(text):
    """The open link's service_suspended notice, exactly: its text; raises
    Refused (too_large over 1024 bytes as received, not_strict_json,
    malformed)."""
    o = relay_object(text, "service_suspended", SERVICE_NOTICE_MAX)
    if set(o) != {"type", "op", "v", "text"} or not service_text_ok(o["text"]):
        raise Refused("malformed")
    return o["text"]


def host_features(text):
    """A host's host_features announcement, exactly: the listed names this
    reader knows (host.senders and host.native_mail are defined, in that
    order); raises Refused (too_large over 1024 bytes as received,
    not_strict_json, malformed)."""
    o = relay_object(text, "host_features", HOST_FEATURES_MAX)
    names = o.get("features")
    if (
        set(o) != {"type", "op", "v", "features"}
        or not isinstance(names, list)
        or len(names) > 8
        or len(set(n for n in names if isinstance(n, str))) != len(names)
        or not all(isinstance(n, str) and re.fullmatch(r"[a-z0-9._-]{1,64}", n) for n in names)
    ):
        raise Refused("malformed")
    return [n for n in ["host.senders", "host.native_mail"] if n in names]


def check_route_replies(file, data, report):
    """Every relay reply's verdict and every service_suspended notice's,
    from the readers above: a valid case reads to its `expect`, an invalid
    one is refused with its code; a verifier code never carries a text, and
    service_suspended is no verifier code."""
    replies = data["relay_replies"]
    for vector in replies["valid"]:
        with report.case(file, f"relay reply {vector['label']}") as case:
            got = route_reply(json.dumps(vector["message"], ensure_ascii=False))
            expect = vector["expect"]
            if got[0] == "ok":
                case.equal((got[1], got[2]), (expect["host_id"], expect["head"]), "host_id and head")
            elif got[0] == "refused":
                case.equal((got[1], "text" in expect), (expect["code"], False), "a verifier code, no text")
            else:
                case.equal(("service_suspended", got[1]), (expect["code"], expect["text"]), "service_suspended and its text")
    for vector in replies["invalid"]:
        with report.case(file, f"relay reply {vector['label']}") as case:
            try:
                route_reply(vector["text"])
                case.check(False, "refused")
            except Refused as refused:
                case.equal(refused.code, "malformed", "refused malformed")
    with report.case(file, "relay reply coverage") as case:
        case.check(not set(STATION_ROUTE_REFUSALS) & set(ROUTE_REFUSAL_CODES), "service_suspended is no verifier code")
        kinds = {route_reply(json.dumps(v["message"]))[0] for v in replies["valid"]}
        case.equal(kinds, {"ok", "refused", "suspended"}, "an ok, a verifier code and a suspension")
    notices = data["service_suspended"]
    for vector in notices["valid"]:
        with report.case(file, f"service_suspended {vector['label']}") as case:
            text = vector["text"] if "text" in vector else json.dumps(vector["message"], ensure_ascii=False)
            case.equal(service_notice(text), vector["expect"]["text"], "its text")
    for vector in notices["invalid"]:
        with report.case(file, f"service_suspended {vector['label']}") as case:
            try:
                service_notice(vector["text"])
                case.check(False, "refused")
            except Refused as refused:
                case.equal(refused.code, vector["code"], "the refusal's code")
    announcements = data["host_features"]
    for vector in announcements["valid"]:
        with report.case(file, f"host_features {vector['label']}") as case:
            text = vector["text"] if "text" in vector else json.dumps(vector["message"], ensure_ascii=False)
            got = host_features(text)
            case.equal(got, vector["expect"]["features"], "the known features")
            case.equal("host.senders" in got, vector["expect"]["lists_senders"], "lists_senders")
    for vector in announcements["invalid"]:
        with report.case(file, f"host_features {vector['label']}") as case:
            try:
                host_features(vector["text"])
                case.check(False, "refused")
            except Refused as refused:
                case.equal(refused.code, vector["code"], "the refusal's code")
    with report.case(file, "host_features coverage") as case:
        case.check(len(announcements["valid"]) >= 4 and len(announcements["invalid"]) >= 10, "enough cases")


# ------------------------------------------------ r9-vectors-verifier-report

# A member's signed verifier report (session-v1 R9.2 "How a verifier reports
# itself"; agreed for implementation on Astation #101): its body's fields,
# the body's challenge echo, and the challenge a minter stores.
VR_BODY_FIELDS = ["account_id", "challenge", "genesis_hash", "head", "process", "signer", "slot", "type", "v", "verifier"]
VR_ECHO_FIELDS = ["connection", "expires_at", "issued_at", "nonce", "origin"]
VR_CHALLENGE_FIELDS = ["connection", "expires_at", "issued_at", "nonce", "origin", "signer", "slot"]
VR_LABEL = "atem-verifier-report-v1"
VR_MAX_LEASE_MS = 30_000
VR_MAX_CHALLENGE_BYTES = 4096
VR_MAX_OBJECT_BYTES = 16 * 1024
# The report's signer: an r9 principal name with an opaque id; only a
# member and a service can sign (the others are unknown_signer).
VR_SIGNER = r"(member|service|host|browser):([A-Za-z0-9._:-]{1,128})"


def b64u_encode(raw):
    import base64

    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def vr_int(v, low=0):
    return type(v) is int and low <= v <= SAFE_MAX


def vr_b64u(v, n):
    try:
        return isinstance(v, str) and len(b64u_decode(v)) == n
    except ValueError:
        return False


def vr_echo(o):
    """The fields a challenge and a body's echo share, by R9.2's report
    rules; raises Refused("malformed")."""
    if not isinstance(o["origin"], str) or not relay_origin_ok(o["origin"]):
        raise Refused("malformed")
    if not vr_int(o["connection"], 1) or not vr_b64u(o["nonce"], 32):
        raise Refused("malformed")
    issued, expires = o["issued_at"], o["expires_at"]
    if not vr_int(issued) or not vr_int(expires) or not 0 < expires - issued <= VR_MAX_LEASE_MS:
        raise Refused("malformed")


def vr_strict(text, bound):
    if len(text.encode("utf-8")) > bound:
        raise Refused("malformed")
    try:
        return relay_parse(text)
    except ValueError:  # NotStrict, and json's own errors
        raise Refused("malformed")


def read_vr_challenge(text):
    """ReportChallenge::parse as written from the file's note: exactly the
    seven fields, the signer a member or a service."""
    value = vr_strict(text, VR_MAX_CHALLENGE_BYTES)
    if not isinstance(value, dict) or sorted(value) != VR_CHALLENGE_FIELDS:
        raise Refused("malformed")
    signer = value["signer"]
    m = re.fullmatch(VR_SIGNER, signer) if isinstance(signer, str) else None
    if m is None or m.group(1) not in ("member", "service"):
        raise Refused("malformed")
    if not isinstance(value["slot"], str) or re.fullmatch(OPAQUE_ID, value["slot"]) is None:
        raise Refused("malformed")
    vr_echo(value)
    return value


def vr_arrays_ok(value, path=()):
    """No null anywhere; an array only at verifier.actions (a set: strictly
    ascending by bytes)."""
    if value is None:
        return False
    if isinstance(value, dict):
        return all(vr_arrays_ok(v, path + (k,)) for k, v in value.items())
    if isinstance(value, list):
        if path != ("verifier", "actions") or not all(isinstance(v, str) for v in value):
            return False
        raw = [v.encode() for v in value]
        return all(a < b for a, b in zip(raw, raw[1:]))
    return True


def read_vr_report(text):
    """The report as the shared core reads it: strict I-JSON within 16 KiB,
    exactly body and sig, the body's jcs within 4,096 bytes, exactly its
    fields at every level and each field's grammar. Returns (body, sig)."""
    value = vr_strict(text, VR_MAX_OBJECT_BYTES)
    if not isinstance(value, dict) or sorted(value) != ["body", "sig"]:
        raise Refused("malformed")
    body = value["body"]
    try:
        sig = b64u_decode(value["sig"])
    except ValueError:
        raise Refused("malformed")
    if not isinstance(body, dict) or not vr_arrays_ok(body):
        raise Refused("malformed")
    if body.get("type") != "atem-verifier-report" or type(body.get("v")) is not int or body["v"] != 1:
        raise Refused("malformed")
    if len(jcs(body).encode("utf-8")) > MAX_BODY_BYTES or sorted(body) != VR_BODY_FIELDS:
        raise Refused("malformed")
    account = body["account_id"]
    if not isinstance(account, str) or not 1 <= len(account.encode()) <= 128:
        raise Refused("malformed")
    for text_field in ("genesis_hash",):
        if not isinstance(body[text_field], str) or re.fullmatch(HEX64, body[text_field]) is None:
            raise Refused("malformed")
    head = body["head"]
    if (
        not isinstance(head, dict) or sorted(head) != ["hash", "seq"] or not vr_int(head["seq"], 1)
        or not isinstance(head["hash"], str) or re.fullmatch(HEX64, head["hash"]) is None
    ):
        raise Refused("malformed")
    if not isinstance(body["signer"], str) or re.fullmatch(VR_SIGNER, body["signer"]) is None:
        raise Refused("malformed")
    if not isinstance(body["slot"], str) or re.fullmatch(OPAQUE_ID, body["slot"]) is None:
        raise Refused("malformed")
    if not vr_b64u(body["process"], 16):
        raise Refused("malformed")
    echo = body["challenge"]
    if not isinstance(echo, dict) or sorted(echo) != VR_ECHO_FIELDS:
        raise Refused("malformed")
    vr_echo(echo)
    if not verifier_ok(body["verifier"]):
        raise Refused("malformed")
    return body, sig


class VrList:
    """A device list as the report's checks read it, replayed from L and a
    case's chain: who is a member of which kind and with which key, the
    chain's entry hashes, and a freeze. A recovery_add is pending until a
    recovery_approve naming its entry_hash makes it take effect (its member
    then current: `recovered`) or a recovery_veto cancels it (R9.5), as the
    shared verifier reads them. Its 24 h wait never ends here: each of the
    vectors' lists is read at one host clock reading, the one its entries
    were carried at."""

    def __init__(self, bodies, frozen):
        self.members, self.hashes, self.frozen = {}, [], frozen
        self.recovered = set()
        pending = {}
        for body in bodies:
            self.hashes.append(sha256(enc(["atem-membership-hash-v1", jcs(body)])).hex())
            action = body["action"]
            if action in ("genesis", "add"):
                member = body["member"]
                self.members[member["device_id"]] = dict(member, standing="active")
            elif action == "recovery_add":
                self.members[body["member"]["device_id"]] = dict(body["member"], standing="pending")
                pending[self.hashes[-1]] = body["member"]["device_id"]
            elif action in ("recovery_approve", "recovery_veto") and body["target"] in pending:
                device_id = pending.pop(body["target"])
                if action == "recovery_approve":
                    self.members[device_id]["standing"] = "active"
                    self.recovered.add(device_id)
                else:
                    self.members[device_id]["standing"] = "cancelled"
            elif action == "set_roles" and "roles" in body:
                # Roles change, the standing and the key don't.
                self.members[body["device_id"]]["roles"] = body["roles"]
            elif action == "remove":
                self.members[body["device_id"]]["standing"] = "removed"
        self.account_id = bodies[0]["account_id"]
        self.genesis_hash = self.hashes[0]

    def head(self):
        return {"seq": len(self.hashes), "hash": self.hashes[-1]}

    def signer(self, signer, now):
        """(kind, alg, public key) of a current signer, or Refused."""
        m = re.fullmatch(VR_SIGNER, signer)
        kind = {"member": "native", "service": "service"}.get(m.group(1))
        member = self.members.get(m.group(2))
        if kind is None or member is None or member["standing"] != "active" or member["kind"] != kind:
            raise Refused("unknown_signer")
        if kind == "service" and now >= member["expires_at"]:
            raise Refused("signer_expired")
        return kind, member["auth_key"]["alg"], b64u_decode(member["auth_key"]["pub"])


def vr_verify(text, lst, expected, now):
    """verify_verifier_report, from the file's note: the first failure in
    the agreed order, or the verified report."""
    body, sig = read_vr_report(text)
    if lst.frozen:
        raise Refused("frozen")
    if body["account_id"] != lst.account_id or body["genesis_hash"] != lst.genesis_hash:
        raise Refused("wrong_account")
    kind, alg, public = lst.signer(body["signer"], now)
    if not verify(alg, public, sig, enc([VR_LABEL, jcs(body)])):
        raise Refused("bad_signature")
    head = body["head"]
    if head["seq"] > len(lst.hashes):
        raise Refused("stale_log")
    if lst.hashes[head["seq"] - 1] != head["hash"]:
        raise Refused("fork")
    if body["signer"] != expected["signer"]:
        raise Refused("signer_mismatch")
    if body["slot"] != expected["slot"]:
        raise Refused("slot_mismatch")
    if any(body["challenge"][k] != expected[k] for k in VR_ECHO_FIELDS):
        raise Refused("challenge_mismatch")
    if now >= expected["expires_at"]:
        raise Refused("expired")
    return {
        "signer": body["signer"], "kind": kind, "slot": body["slot"], "process": body["process"],
        "connection": body["challenge"]["connection"], "head": head, "at_head": head == lst.head(),
        "inventory": body["verifier"], "expires_at": body["challenge"]["expires_at"],
    }


def vr_normalize(origin):
    """station_route::normalize_relay for a configured Station: the scheme
    and host lowercased, a default port and a lone trailing "/" dropped;
    None for anything it refuses."""
    if not isinstance(origin, str) or not origin.isascii() or len(origin) > 1024 or "@" in origin:
        return None
    m = re.fullmatch(r"([A-Za-z][A-Za-z0-9+.-]*)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::([0-9]{1,5}))?/?", origin)
    if m is None:
        return None
    scheme, host, port = m.group(1).lower(), m.group(2).lower(), m.group(3)
    if port is not None and int(port) == {"https": 443, "http": 80}.get(scheme):
        port = None
    out = f"{scheme}://{host}" + (f":{int(port)}" if port is not None else "")
    return out if relay_origin_ok(out) else None


def vr_build(case, lst, inventory):
    """verifier_report_body, from the file's note: the body but its process,
    or Refused."""
    signer, slot, now, challenge = case["signer"], case["slot"], case["now_ms"], case["challenge"]
    m = re.fullmatch(VR_SIGNER, signer)
    if m is None or m.group(1) not in ("member", "service") or re.fullmatch(OPAQUE_ID, slot) is None:
        raise Refused("malformed")
    station = vr_normalize(case["station"])
    if station is None:
        raise Refused("malformed")
    if lst.frozen:
        raise Refused("frozen")
    if challenge["origin"] != station:
        raise Refused("origin_mismatch")
    if challenge["signer"] != signer:
        raise Refused("signer_mismatch")
    if challenge["slot"] != slot:
        raise Refused("slot_mismatch")
    lst.signer(signer, now)
    if now >= challenge["expires_at"]:
        raise Refused("expired")
    return {
        "type": "atem-verifier-report", "v": 1, "account_id": lst.account_id, "genesis_hash": lst.genesis_hash,
        "head": lst.head(), "signer": signer, "slot": slot,
        "challenge": {k: challenge[k] for k in VR_ECHO_FIELDS}, "verifier": inventory,
    }


def vr_sign(keys, name, message):
    """A signature by an r9-vectors-keys key (`<name>/<part>`), P-256 low S."""
    key_name, part = name.split("/")
    entry = keys.keys[key_name]
    key = entry if part == "" else entry[part]
    secret = unhex(key["secret_hex"])
    if key["alg"] == "ed25519":
        return ed25519.Ed25519PrivateKey.from_private_bytes(secret).sign(message)
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    der = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1()).sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    s = min(s, P256_N - s)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def report_bodies(data, mlog, labels):
    """Log L's entry bodies, then the file's `entries` named by `labels`."""
    entries = {e["label"]: e for e in data["entries"]}
    return [v["entry"]["body"] for v in mlog["log"]] + [entries[label]["entry"]["body"] for label in labels]


def check_report_entries(case, data, mlog):
    """Each of a report file's `entries`: it chains on L and the entries it
    extends (`on`), its seq and entry_hash, and its signature by its
    signer's key on that list (a current member's auth_key, or the recovery
    key of L's genesis)."""
    for e in data["entries"]:
        body = e["entry"]["body"]
        base = report_bodies(data, mlog, e["on"])
        case.equal(body["prev_hash"], sha256(enc(["atem-membership-hash-v1", jcs(base[-1])])).hex(), f"{e['label']} chains on L + {e['on']}")
        case.equal(body["seq"], len(base) + 1, f"{e['label']} seq")
        case.equal(sha256(enc(["atem-membership-hash-v1", jcs(body)])).hex(), e["entry_hash"], f"{e['label']} entry_hash")
        if body["signer"] == "recovery":
            key = base[0]["recovery_key"]
        else:
            member = VrList(base, False).members.get(body["signer"], {})
            key = member.get("auth_key") if member.get("standing") == "active" else None
        case.check(
            key is not None and verify(key["alg"], b64u_decode(key["pub"]), b64u_decode(e["entry"]["sig"]), enc(["atem-membership-entry-v1", jcs(body)])),
            f"{e['label']} signed by {body['signer']}",
        )


def report_list(c, data, mlog, cls):
    """A case's list: L, its chain (each entry extending the ones before
    it), then its `freeze` carriage when it names one."""
    entries = {e["label"]: e for e in data["entries"]}
    for i, label in enumerate(c["chain"]):
        if entries[label]["on"] != c["chain"][:i]:
            raise ValueError(f"{label} doesn't extend {c['chain'][:i]}")
    bodies = report_bodies(data, mlog, c["chain"])
    frozen = False
    if "freeze" in c:
        # A carriage at a position the list holds, by a current manager,
        # another body: the conflict rule freezes (R9.4).
        others = {v["label"]: v["entry"]["body"] for v in mlog["log"] + mlog["others"]}
        other = others[c["freeze"]]
        signer = VrList(bodies, False).members.get(other["signer"], {})
        frozen = (
            other["seq"] <= len(bodies)
            and jcs(other) != jcs(bodies[other["seq"] - 1])
            and signer.get("standing") == "active"
            and "manage" in signer.get("roles", [])
        )
    return cls(bodies, frozen)


def check_verifier_report(file, data, report, context):
    """Every case's verdict derived here from the file's note (R9.2's report
    as agreed on Astation #101): each challenge text read or refused; each
    report's code in the agreed order, or its verified fields, against log
    L and the case's chain (the entries' signatures verified with dev-mac's
    key, the hashes recomputed), the valid reports' jcs, signing input and
    signature by their signer's key; the builder's bodies (but their
    process) and refusals; and the immutable request's finishes, signed
    here (P-256 with a fresh nonce) over the held body with the vectors'
    process."""
    keys = context["keys"]
    mlog = context["membership_log"]
    inventory = {"version": VERIFIER_VERSION, "actions": KNOWN_ACTIONS}
    entries = {e["label"]: e for e in data["entries"]}
    with report.case(file, "entries") as case:
        check_report_entries(case, data, mlog)
        desk = entries["VR7_add_desk"]["entry"]["body"]["member"]
        case.equal((desk["auth_key"]["alg"], b64u_decode(desk["auth_key"]["pub"])), ("ed25519", keys.public("dev-desk", "auth")), "dev-desk's Ed25519 key")
        case.equal(jcs(entries["VR7_recovery_add_newmac"]["entry"]), jcs(next(v["entry"] for v in mlog["others"] if v["label"] == "R7")), "VR7_recovery_add_newmac is R7, byte for byte")

    def lst(c):
        return report_list(c, data, mlog, VrList)

    for c in data["challenges"]:
        with report.case(file, f"challenge {c['label']}") as case:
            try:
                fields = read_vr_challenge(c["text"])
                case.equal(fields, c.get("fields"), "read, its fields")
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
    codes = set()
    for c in data["valid"] + data["invalid"]:
        with report.case(file, f"report {c['label']}") as case:
            expected = read_vr_challenge(json.dumps(c["challenge"]))
            try:
                verified = vr_verify(c["report"], lst(c), expected, c["now_ms"])
                case.equal(verified, c.get("expect"), "verified")
                body = json.loads(c["report"])["body"]
                case.equal(jcs(body), c["jcs"], "jcs")
                case.equal(enc([VR_LABEL, jcs(body)]).hex(), c["signing_input_hex"], "signing input")
                name, part = c["signed_with"].split("/")
                case.check(
                    verify(keys.keys[name][part]["alg"], keys.public(name, part), b64u_decode(json.loads(c["report"])["sig"]), enc([VR_LABEL, jcs(body)])),
                    f"signed by {c['signed_with']}",
                )
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
                codes.add(e.code)
                if c["label"] == "high_s_signature":
                    # A genuine malleation: S above n / 2, and its low-S twin
                    # is the signer's valid signature.
                    report_ = json.loads(c["report"])
                    sig = b64u_decode(report_["sig"])
                    s_ = int.from_bytes(sig[32:], "big")
                    case.check(s_ > P256_N // 2, "S is high")
                    twin = sig[:32] + (P256_N - s_).to_bytes(32, "big")
                    case.check(verify("p256", keys.public("dev-phone", "auth"), twin, enc([VR_LABEL, jcs(report_["body"])])), "its low-S twin verifies")
    with report.case(file, "coverage") as case:
        case.equal(sorted(codes), sorted(["malformed", "frozen", "wrong_account", "unknown_signer", "signer_expired", "bad_signature", "stale_log", "fork", "signer_mismatch", "slot_mismatch", "challenge_mismatch", "expired"]), "every verifier code")
        labels = {c["label"] for c in data["valid"] + data["invalid"]}
        for label in ("native_after_set_roles", "native_after_set_roles_at_head", "pending_recovery_subject", "high_s_signature"):
            case.check(label in labels, f"{label} present")
    for c in data["builder"] + data["request"]:
        with report.case(file, f"builder {c['label']}") as case:
            try:
                body = vr_build(c, lst(c), inventory)
                case.equal(body, c.get("body_but_process"), "the body but its process")
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
    for c in data["request"]:
        with report.case(file, f"request {c['label']}") as case:
            case.equal(c["sign_request"], {"purpose": "verifier_report", "fresh_confirmation": False, "label": VR_LABEL}, "sign request")
            held = dict(c["body_but_process"], process=b64u_encode(b"vectors-process!"))
            signer_alg = keys.keys[c["key"].split("/")[0]]["auth"]["alg"]
            signer_pub = keys.public(c["key"].split("/")[0], "auth")
            for f in c["finishes"]:
                if f["over"] == "held":
                    over = held
                else:
                    over = dict(held, slot=f["over"]["slot"])
                sig = vr_sign(keys, f["signed_with"], enc([VR_LABEL, jcs(over)]))
                ok = verify(signer_alg, signer_pub, sig, enc([VR_LABEL, jcs(held)]))
                case.equal(ok, "code" not in f, f"{f['label']}: {'taken' if ok else 'refused'}")
                if not ok:
                    case.equal(f["code"], "bad_signature", f"{f['label']}: bad_signature")


# ------------------------------------------------ r9-vectors-signer-report

# A native manager's signed report of its control-record signing journal
# (host-work-v1 §11.1 "The signer report"; Astation #114 item 4, agreed on
# #114 comment 7089435073): the verifier report's core with a recovery and a
# journal in place of the inventory. Version 2 (Astation #114 comment
# 7208700195): the journal commits to its process roster; v1 is refused.
SR_BODY_FIELDS = sorted(["account_id", "challenge", "genesis_hash", "head", "journal", "process", "recovery", "signer", "slot", "type", "v"])
SR_CHALLENGE_FIELDS = sorted(VR_CHALLENGE_FIELDS + ["recovery"])
SR_RECOVERY_FIELDS = ["candidate_feed_id", "evidence_hash", "generation", "plan_id", "source_hash"]
SR_JOURNAL_FIELDS = ["drafts", "drafts_hash", "id", "processes", "processes_hash", "records", "records_hash", "revision", "since"]
SR_LABEL = "atem-signer-report-v2"
SR_RECORDS = "atem-signer-report-records-v1"
SR_DRAFTS = "atem-signer-report-drafts-v1"
SR_PROCESSES = "atem-signer-report-processes-v1"
# A roster holds at most this many process generations (as the adapter hands
# it and as a report's is exported).
SR_MAX_PROCESSES = 4096
# The vectors' reports' own process (a builder's is its loaded core's).
SR_PROCESS = b"vectors-process!"
SR_MAX_GENERATION = 2**63 - 1
SR_VERIFY_ORDER = [
    "malformed", "frozen", "wrong_account", "unknown_signer", "not_a_manager", "bad_signature", "stale_log", "fork",
    "signer_mismatch", "slot_mismatch", "challenge_mismatch", "recovery_mismatch", "records_mismatch",
    "processes_mismatch", "expired",
]


def sr_device_id(text, prefix):
    """`<prefix><id>`, the id opaque and not the reserved `recovery`."""
    return (
        isinstance(text, str) and text.startswith(prefix)
        and re.fullmatch(OPAQUE_ID, text[len(prefix):]) is not None and text[len(prefix):] != "recovery"
    )


def sr_flat(value):
    """No null and no array anywhere (a control record's body and a signer
    report's have no array)."""
    if value is None or isinstance(value, list):
        return False
    if isinstance(value, dict):
        return all(sr_flat(v) for v in value.values())
    return True


def sr_control_body(value):
    """A control record's body as the builder reads a journal's: the
    control vectors' reader (read_control_body), every refusal of it
    `malformed`."""
    try:
        return read_control_body(value)
    except Refused:
        raise Refused("malformed")


# Why a body isn't one of the plan's records, in the order the predicate
# checks (signer_report_plan_record).
SR_OUT_OF_PLAN = ["another_account", "another_genesis", "another_signer", "another_origin"]


def sr_plan_record(body, lst, member, origin):
    """The plan predicate (B2) on a control-record body as sr_control_body
    reads it, from the file's note: None when it is one of the plan's
    records by `member:<member>` at `origin` (a service's revoke or
    interrupt_running naming `origin`), else why not, in the order checked:
    another_account, another_genesis, another_signer, then another_origin.
    This member's cover, hold or release is Refused("malformed") (judged
    after the signer, before the origin: a native manager signs none)."""
    if body["account_id"] != lst.account_id:
        return "another_account"
    if body["genesis_hash"] != lst.genesis_hash:
        return "another_genesis"
    if body["signer"] != f"member:{member}":
        return "another_signer"
    if body["action"] in ("cover", "hold", "release"):
        raise Refused("malformed")
    return None if body["origin"] == origin else "another_origin"


def sr_of_plan(body, lst, member, origin):
    """One of the plan's records by `member:<member>` (B2): the predicate
    answers it in the plan."""
    try:
        return sr_plan_record(body, lst, member, origin) is None
    except Refused:
        return False


def sr_plan_predicate(c, lst):
    """signer_report_plan_record, from the file's note: the member
    member:<id> and the origin in its exact form (else malformed), the body
    read as the builder reads a journal's (strict within 16 KiB, exactly a
    control record's body, else malformed), then the predicate."""
    m = re.fullmatch(VR_SIGNER, c["member"])
    if m is None or m.group(1) != "member" or not relay_origin_ok(c["origin"]):
        raise Refused("malformed")
    body = sr_control_body(vr_strict(c["body"], VR_MAX_OBJECT_BYTES))
    return sr_plan_record(body, lst, m.group(2), c["origin"])


def sr_set_hash(label, digests):
    return sha256(enc([label] + sorted(digests))).hex()


def sr_recovery_ok(o):
    """The recovery's five fields: generation a canonical decimal 1 to 2^63 - 1,
    plan_id and candidate_feed_id UUID v4, the hashes lowercase hex."""
    if not isinstance(o, dict) or sorted(o) != SR_RECOVERY_FIELDS:
        return False
    g = o["generation"]
    if not isinstance(g, str) or re.fullmatch(r"[1-9][0-9]{0,18}", g) is None or int(g) > SR_MAX_GENERATION:
        return False
    if not all(isinstance(o[k], str) and re.fullmatch(UUID_V4, o[k]) is not None for k in ("plan_id", "candidate_feed_id")):
        return False
    return all(isinstance(o[k], str) and re.fullmatch(HEX64, o[k]) is not None for k in ("source_hash", "evidence_hash"))


def sr_journal_ok(o):
    if not isinstance(o, dict) or sorted(o) != SR_JOURNAL_FIELDS:
        return False
    return (
        vr_b64u(o["id"], 16) and vr_int(o["since"], 1) and vr_int(o["revision"]) and vr_int(o["records"]) and vr_int(o["drafts"])
        and vr_int(o["processes"], 1)
        and all(isinstance(o[k], str) and re.fullmatch(HEX64, o[k]) is not None for k in ("records_hash", "drafts_hash", "processes_hash"))
    )


def sr_roster(ids):
    """A roster as an adapter or an export hands it: at most 4,096 ids, each
    16 bytes of base64url, none twice; the raw ids sorted by bytes, or the
    rule that failed (count, id, duplicate)."""
    if len(ids) > SR_MAX_PROCESSES:
        raise Refused("count")
    raw = []
    for i in ids:
        if not vr_b64u(i, 16):
            raise Refused("id")
        raw.append(b64u_decode(i))
    if len(set(raw)) != len(raw):
        raise Refused("duplicate")
    return sorted(raw)


def sr_processes_hash(raw):
    return sha256(enc([SR_PROCESSES] + sorted(raw))).hex()


def read_sr_challenge(text):
    """SignerReportChallenge::parse as the file's note writes it: the
    verifier report's challenge, its signer a member, and the recovery."""
    value = vr_strict(text, VR_MAX_CHALLENGE_BYTES)
    if not isinstance(value, dict) or sorted(value) != SR_CHALLENGE_FIELDS:
        raise Refused("malformed")
    signer = value["signer"]
    m = re.fullmatch(VR_SIGNER, signer) if isinstance(signer, str) else None
    if m is None or m.group(1) != "member":
        raise Refused("malformed")
    if not isinstance(value["slot"], str) or re.fullmatch(OPAQUE_ID, value["slot"]) is None:
        raise Refused("malformed")
    vr_echo(value)
    if not sr_recovery_ok(value["recovery"]):
        raise Refused("malformed")
    return value


def read_sr_report(text):
    """The report as the shared core reads it: strict I-JSON within 16 KiB,
    exactly body and sig, no null and no array, the body's jcs within 4,096
    bytes, exactly its fields at every level and each field's grammar."""
    value = vr_strict(text, VR_MAX_OBJECT_BYTES)
    if not isinstance(value, dict) or sorted(value) != ["body", "sig"]:
        raise Refused("malformed")
    body = value["body"]
    try:
        sig = b64u_decode(value["sig"])
    except ValueError:
        raise Refused("malformed")
    if not isinstance(body, dict) or not sr_flat(body):
        raise Refused("malformed")
    if body.get("type") != "atem-signer-report" or type(body.get("v")) is not int or body["v"] != 2:
        raise Refused("malformed")
    if len(jcs(body).encode("utf-8")) > MAX_BODY_BYTES or sorted(body) != SR_BODY_FIELDS:
        raise Refused("malformed")
    account = body["account_id"]
    if not isinstance(account, str) or not 1 <= len(account.encode()) <= 128:
        raise Refused("malformed")
    if not isinstance(body["genesis_hash"], str) or re.fullmatch(HEX64, body["genesis_hash"]) is None:
        raise Refused("malformed")
    head = body["head"]
    if (
        not isinstance(head, dict) or sorted(head) != ["hash", "seq"] or not vr_int(head["seq"], 1)
        or not isinstance(head["hash"], str) or re.fullmatch(HEX64, head["hash"]) is None
    ):
        raise Refused("malformed")
    if not isinstance(body["signer"], str) or re.fullmatch(VR_SIGNER, body["signer"]) is None:
        raise Refused("malformed")
    if not isinstance(body["slot"], str) or re.fullmatch(OPAQUE_ID, body["slot"]) is None:
        raise Refused("malformed")
    if not vr_b64u(body["process"], 16):
        raise Refused("malformed")
    echo = body["challenge"]
    if not isinstance(echo, dict) or sorted(echo) != VR_ECHO_FIELDS:
        raise Refused("malformed")
    vr_echo(echo)
    if not sr_recovery_ok(body["recovery"]) or not sr_journal_ok(body["journal"]):
        raise Refused("malformed")
    return body, sig


class SrList(VrList):
    """VrList, with who held manage at some seq of it: a native entering
    with manage (genesis, add, or a recovery_add once it took effect), or
    given it by set_roles. A recovery_add still waiting gives nothing."""

    def __init__(self, bodies, frozen):
        super().__init__(bodies, frozen)
        self.managed = set()
        for body in bodies:
            if body["action"] in ("genesis", "add"):
                member = body["member"]
                if member["kind"] == "native" and "manage" in member["roles"]:
                    self.managed.add(member["device_id"])
            elif body["action"] == "set_roles" and "manage" in body.get("roles", []):
                self.managed.add(body["device_id"])
        # A recovery_add's member (always [control, manage, view]) once its
        # recovery took effect.
        for device_id in self.recovered:
            if "manage" in self.members[device_id]["roles"]:
                self.managed.add(device_id)

    def manager(self, signer):
        """(alg, public key) of a current native member that held manage, or
        Refused (unknown_signer, not_a_manager)."""
        m = re.fullmatch(VR_SIGNER, signer)
        member = self.members.get(m.group(2)) if m.group(1) == "member" else None
        if member is None or member["standing"] != "active" or member["kind"] != "native":
            raise Refused("unknown_signer")
        if m.group(2) not in self.managed:
            raise Refused("not_a_manager")
        return member["auth_key"]["alg"], b64u_decode(member["auth_key"]["pub"])


def sr_exported(exported, journal, lst, member, origin, alg, public):
    """The exported records against the report's records: each a signed
    control record of the plan by this member, its signature verified
    (low S), none twice, their count and records_hash the journal's."""
    digests = []
    for text in exported:
        try:
            value = vr_strict(text, VR_MAX_OBJECT_BYTES)
            if not isinstance(value, dict) or sorted(value) != ["body", "sig"]:
                raise Refused("records_mismatch")
            body = sr_control_body(value["body"])
            sig = b64u_decode(value["sig"])
        except (Refused, ValueError):
            raise Refused("records_mismatch")
        if not sr_of_plan(body, lst, member, origin):
            raise Refused("records_mismatch")
        if not verify(alg, public, sig, enc([CONTROL_LABEL, jcs(body)])):
            raise Refused("records_mismatch")
        digests.append(sha256(jcs(body).encode()))
    if len(set(digests)) != len(digests) or len(digests) != journal["records"]:
        raise Refused("records_mismatch")
    if sr_set_hash(SR_RECORDS, digests) != journal["records_hash"]:
        raise Refused("records_mismatch")
    return [jcs(vr_strict(t, VR_MAX_OBJECT_BYTES)) for t in exported]


def sr_exported_processes(exported, journal, process):
    """The exported roster against the report's processes: the count first
    (and the bound), then each id, none twice, the processes_hash, and the
    report's own process among them; the ids sorted by bytes."""
    if len(exported) != journal["processes"]:
        raise Refused("processes_mismatch")
    try:
        raw = sr_roster(exported)
    except Refused:
        raise Refused("processes_mismatch")
    if sr_processes_hash(raw) != journal["processes_hash"] or b64u_decode(process) not in raw:
        raise Refused("processes_mismatch")
    return [b64u_encode(r) for r in raw]


def sr_verify(text, lst, expected, exported, now, exported_processes):
    """verify_signer_report, from the file's note: the first failure in the
    agreed order, or the verified report."""
    body, sig = read_sr_report(text)
    if lst.frozen:
        raise Refused("frozen")
    if body["account_id"] != lst.account_id or body["genesis_hash"] != lst.genesis_hash:
        raise Refused("wrong_account")
    alg, public = lst.manager(body["signer"])
    if not verify(alg, public, sig, enc([SR_LABEL, jcs(body)])):
        raise Refused("bad_signature")
    head = body["head"]
    if head["seq"] > len(lst.hashes):
        raise Refused("stale_log")
    if lst.hashes[head["seq"] - 1] != head["hash"]:
        raise Refused("fork")
    if body["signer"] != expected["signer"]:
        raise Refused("signer_mismatch")
    if body["slot"] != expected["slot"]:
        raise Refused("slot_mismatch")
    if any(body["challenge"][k] != expected[k] for k in VR_ECHO_FIELDS):
        raise Refused("challenge_mismatch")
    if body["recovery"] != expected["recovery"]:
        raise Refused("recovery_mismatch")
    member = body["signer"][len("member:"):]
    records = sr_exported(exported, body["journal"], lst, member, body["challenge"]["origin"], alg, public)
    processes = sr_exported_processes(exported_processes, body["journal"], body["process"])
    if now >= expected["expires_at"]:
        raise Refused("expired")
    return {
        "signer": body["signer"], "slot": body["slot"], "process": body["process"],
        "connection": body["challenge"]["connection"], "head": head, "at_head": head == lst.head(),
        "recovery": body["recovery"], "journal": body["journal"], "records": records, "processes": processes,
    }


def sr_digests(texts, lst, member, origin):
    """A journal set's bodies, each read strictly as one of the plan's
    records by this member: their digests, or Refused("malformed") (a body
    twice included)."""
    digests = []
    for text in texts:
        try:
            body = sr_control_body(vr_strict(text, VR_MAX_OBJECT_BYTES))
        except Refused:
            raise Refused("malformed")
        if not sr_of_plan(body, lst, member, origin):
            raise Refused("malformed")
        digests.append(sha256(jcs(body).encode()))
    if len(set(digests)) != len(digests):
        raise Refused("malformed")
    return digests


def sr_build(case, lst):
    """signer_report_body, from the file's note: the body but its process
    and its journal.processes_hash (both the loaded core's own: the roster is
    the journal's other ids and, when own_process, the builder's own), or
    Refused."""
    signer, slot, now, challenge, journal = case["signer"], case["slot"], case["now_ms"], case["challenge"], case["journal"]
    m = re.fullmatch(VR_SIGNER, signer)
    if m is None or m.group(1) != "member" or re.fullmatch(OPAQUE_ID, slot) is None:
        raise Refused("malformed")
    station = vr_normalize(case["station"])
    if station is None:
        raise Refused("malformed")
    if lst.frozen:
        raise Refused("frozen")
    if challenge["origin"] != station:
        raise Refused("origin_mismatch")
    if challenge["signer"] != signer:
        raise Refused("signer_mismatch")
    if challenge["slot"] != slot:
        raise Refused("slot_mismatch")
    lst.manager(signer)
    if now >= challenge["expires_at"]:
        raise Refused("expired")
    if not vr_int(journal["since"], 1) or not vr_int(journal["revision"]):
        raise Refused("malformed")
    records = sr_digests(journal["records"], lst, m.group(2), challenge["origin"])
    drafts = sr_digests(journal["drafts"], lst, m.group(2), challenge["origin"])
    # The roster holds the builder's own process; its other ids in their
    # grammar, none twice, the bound counting the own one.
    if case["own_process"] is not True or len(journal["processes"]) + 1 > SR_MAX_PROCESSES:
        raise Refused("malformed")
    try:
        sr_roster(journal["processes"])
    except Refused:
        raise Refused("malformed")
    return {
        "type": "atem-signer-report", "v": 2, "account_id": lst.account_id, "genesis_hash": lst.genesis_hash,
        "head": lst.head(), "signer": signer, "slot": slot,
        "challenge": {k: challenge[k] for k in VR_ECHO_FIELDS}, "recovery": challenge["recovery"],
        "journal": {
            "id": journal["id"], "since": journal["since"], "revision": journal["revision"],
            "records": len(records), "records_hash": sr_set_hash(SR_RECORDS, records),
            "drafts": len(drafts), "drafts_hash": sr_set_hash(SR_DRAFTS, drafts),
            "processes": len(journal["processes"]) + 1,
        },
    }


def check_signer_report(file, data, report, context):
    """Every case's verdict derived here from the file's note (host-work-v1
    §11.1's signer report as agreed on Astation #114): the chain's entries;
    each record's body, jcs, digest and signature by its signer's key; each
    challenge text read or refused; each report's code in the agreed order,
    or its verified fields, with its exported records against the report's
    journal (each read as a control record of the plan by the signer,
    verified, the count and the sorted-digest hash), against log L and the
    case's chain; the valid reports' jcs, signing input and signature; the
    builder's bodies (but their process) and refusals, the set hashes
    recomputed from the journal's bodies; and the immutable request's
    finishes, signed here (P-256 with a fresh nonce) over the held body with
    the vectors' process."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {e["label"]: e for e in data["entries"]}
    with report.case(file, "entries") as case:
        check_report_entries(case, data, mlog)
        desk = entries["SR7_add_desk"]["entry"]["body"]["member"]
        case.equal((desk["auth_key"]["alg"], b64u_decode(desk["auth_key"]["pub"])), ("ed25519", keys.public("dev-desk", "auth")), "dev-desk's Ed25519 key")
        case.check("manage" not in desk["roles"], "dev-desk added without manage")
        case.equal(jcs(entries["SR7_recovery_add_newmac"]["entry"]), jcs(next(v["entry"] for v in mlog["others"] if v["label"] == "R7")), "SR7_recovery_add_newmac is R7, byte for byte")
        case.equal(jcs(entries["SR8_recovery_approve_newmac"]["entry"]), jcs(next(v["entry"] for v in mlog["others"] if v["label"] == "A8")), "SR8_recovery_approve_newmac is A8, byte for byte")

    def lst(c):
        return report_list(c, data, mlog, SrList)

    for rec in data["records"]:
        with report.case(file, f"record {rec['label']}") as case:
            body = sr_control_body(rec["body"])
            case.equal(jcs(body), rec["jcs"], "jcs")
            case.equal(sha256(rec["jcs"].encode()).hex(), rec["digest_hex"], "digest = SHA-256(jcs(body))")
            case.equal(rec["record"]["body"], rec["body"], "the record's body")
            name, part = rec["signed_with"].split("/")
            case.check(
                verify(keys.keys[name][part]["alg"], keys.public(name, part), b64u_decode(rec["record"]["sig"]), enc([CONTROL_LABEL, rec["jcs"]])),
                f"signed by {rec['signed_with']}",
            )
            case.equal(body["signer"], f"member:{name}", "signed by the member it names")
    for c in data["challenges"]:
        with report.case(file, f"challenge {c['label']}") as case:
            try:
                fields = read_sr_challenge(c["text"])
                case.equal(fields, c.get("fields"), "read, its fields")
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
    codes = set()
    for c in data["valid"] + data["invalid"]:
        with report.case(file, f"report {c['label']}") as case:
            expected = read_sr_challenge(json.dumps(c["challenge"]))
            try:
                verified = sr_verify(c["report"], lst(c), expected, c["exported"], c["now_ms"], c["exported_processes"])
                case.equal(verified, c.get("expect"), "verified")
                body = json.loads(c["report"])["body"]
                case.equal(jcs(body), c["jcs"], "jcs")
                case.equal(enc([SR_LABEL, jcs(body)]).hex(), c["signing_input_hex"], "signing input")
                name, part = c["signed_with"].split("/")
                case.check(
                    verify(keys.keys[name][part]["alg"], keys.public(name, part), b64u_decode(json.loads(c["report"])["sig"]), enc([SR_LABEL, jcs(body)])),
                    f"signed by {c['signed_with']}",
                )
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
                codes.add(e.code)
                if c["label"] == "high_s_signature":
                    report_ = json.loads(c["report"])
                    sig = b64u_decode(report_["sig"])
                    s_ = int.from_bytes(sig[32:], "big")
                    case.check(s_ > P256_N // 2, "S is high")
                    twin = sig[:32] + (P256_N - s_).to_bytes(32, "big")
                    case.check(verify("p256", keys.public("dev-phone", "auth"), twin, enc([SR_LABEL, jcs(report_["body"])])), "its low-S twin verifies")
                if c["label"] == "v1_report":
                    report_ = json.loads(c["report"])
                    body = report_["body"]
                    case.check(body["v"] == 1 and "processes" not in body["journal"], "a v1 body")
                    case.check(
                        verify("p256", keys.public("dev-phone", "auth"), b64u_decode(report_["sig"]), enc(["atem-signer-report-v1", jcs(body)])),
                        "signed under the retired v1 label",
                    )
    with report.case(file, "coverage") as case:
        case.equal(sorted(codes), sorted(SR_VERIFY_ORDER), "every verifier code")
        labels = {c["label"] for c in data["valid"] + data["invalid"]}
        for label in (
            "at_head", "at_ancestor", "zero_records", "drafts_only", "reinstalled_journal", "demoted_manager",
            "not_a_manager", "recovered_manager", "pending_recovery_subject", "high_s_signature", "signer_mismatch", "slot_mismatch", "records_one_missing",
            "records_one_extra", "records_signed_after_report", "records_possibly_signed", "records_body_without_signature",
            "records_wrong_signer", "records_another_origin", "records_duplicate", "expired_at_expires_at",
            "one_process", "several_processes", "processes_one_missing", "processes_one_extra", "processes_duplicate",
            "processes_own_absent", "processes_count_mismatch", "processes_id_15_bytes", "processes_another_set",
            "v1_report", "v_1",
        ):
            case.check(label in labels, f"{label} present")
        mismatched = {c["label"] for c in data["invalid"] if c["code"] == "recovery_mismatch"}
        case.equal(len(mismatched), 5, "each recovery field mismatched")
    reasons = set()
    for c in data["plan_predicate"]:
        with report.case(file, f"plan predicate {c['label']}") as case:
            try:
                why = sr_plan_predicate(c, lst(c))
                got = {"in_plan": why is None} if why is None else {"in_plan": False, "reason": why}
                case.equal(got, {k: c[k] for k in ("in_plan", "reason", "code") if k in c}, "the answer")
                if why is not None:
                    reasons.add(why)
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
    with report.case(file, "plan predicate coverage") as case:
        case.equal(sorted(reasons), sorted(SR_OUT_OF_PLAN), "every reason")
        labels = {c["label"] for c in data["plan_predicate"]}
        for label in (
            "service_revoke", "service_interrupt", "about_a_host",
            "another_origin", "another_member", "another_account", "another_genesis", "cover", "hold", "release",
            "hold_at_another_origin", "frozen_list", "demoted_manager", "origin_not_exact", "member_a_service",
        ):
            case.check(label in labels, f"{label} present")
    built = set()
    for c in data["builder"] + data["request"]:
        with report.case(file, f"builder {c['label']}") as case:
            try:
                body = sr_build(c, lst(c))
                case.equal(body, c.get("body_but_process"), "the body but its process and its roster's hash")
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
            built.add(c["label"])
    with report.case(file, "builder roster coverage") as case:
        for label in ("one_process", "several_processes", "no_own_process", "no_process", "process_twice", "process_id_15_bytes"):
            case.check(label in built, f"{label} present")
    for c in data["request"]:
        with report.case(file, f"request {c['label']}") as case:
            case.equal(c["sign_request"], {"purpose": "signer_report", "fresh_confirmation": True, "label": SR_LABEL}, "sign request")
            held = dict(c["body_but_process"], process=b64u_encode(SR_PROCESS))
            roster = [b64u_decode(p) for p in c["journal"]["processes"]] + [SR_PROCESS]
            held["journal"] = dict(held["journal"], processes_hash=sr_processes_hash(roster))
            signer_alg = keys.keys[c["key"].split("/")[0]]["auth"]["alg"]
            signer_pub = keys.public(c["key"].split("/")[0], "auth")
            for f in c["finishes"]:
                over = held if f["over"] == "held" else dict(held, slot=f["over"]["slot"])
                sig = vr_sign(keys, f["signed_with"], enc([SR_LABEL, jcs(over)]))
                ok = verify(signer_alg, signer_pub, sig, enc([SR_LABEL, jcs(held)]))
                case.equal(ok, "code" not in f, f"{f['label']}: {'taken' if ok else 'refused'}")
                if not ok:
                    case.equal(f["code"], "bad_signature", f"{f['label']}: bad_signature")


# ------------------------------------------------ r9-vectors-resigned-copy

# A current manager's re-signed copy of a removed or demoted manager's stop
# (host-work-v1 §11.1, condition (c); agreed with Astation, Astation #114
# comments 7208700195 and 7209301522): check_resigned_copy's codes in the
# order its checks run.
RC_CODES = [
    "malformed", "not_a_stop", "original_invalid", "copy_invalid", "same_record_id", "intent_mismatch",
    "feed_mismatch",
]
RC_INTENT_FIELDS = [
    "about.by", "about.integration_id", "account_id", "action", "genesis_hash", "interrupt_running", "origin",
    "principal", "principal_key",
]


def rc_read(text):
    """A control record as check_resigned_copy reads one: strict I-JSON
    within 16 KiB, then the control vectors' reader (read_control_record),
    every refusal of either `malformed`. Returns (body, sig)."""
    try:
        return read_control_record(vr_strict(text, VR_MAX_OBJECT_BYTES))
    except Refused:
        raise Refused("malformed")


def rc_intent(o, c, candidate):
    """The stop intent field by field in the body's order: (code, detail)
    of the first that differs, or the feed the copy names."""
    for field in ("account_id", "genesis_hash", "origin"):
        if o[field] != c[field]:
            return ("intent_mismatch", field), None
    if c["feed_id"] == o["feed_id"]:
        feed = "original"
    elif c["feed_id"] == candidate:
        feed = "candidate"
    else:
        return ("feed_mismatch", None), None
    for field in ("principal", "principal_key", "action", "interrupt_running"):
        if o.get(field) != c.get(field):
            return ("intent_mismatch", field), None
    for sub in ("integration_id", "by"):
        if o["about"][sub] != c["about"][sub]:
            return ("intent_mismatch", f"about.{sub}"), None
    return None, feed


def rc_check(c, devices, frozen):
    """check_resigned_copy, from the file's note: {"code", "detail"?} of the
    first check that fails, or the copy. `devices` is the case's list
    (`frozen`: its carriage froze it); the copy's verify_control verdict is
    control_verdict's on it."""
    def refused(code, detail=None):
        return {"code": code, **({"detail": detail} if detail is not None else {})}

    try:
        o, osig = rc_read(c["original_json"])
    except Refused:
        return refused("malformed", "original")
    try:
        k, ksig = rc_read(c["copy_json"])
    except Refused:
        return refused("malformed", "copy")
    if re.fullmatch(UUID_V4, c["candidate_feed_id"]) is None:
        return refused("malformed", "candidate_feed_id")
    if frozen:
        return refused("malformed", "list frozen")
    if o["action"] not in ("revoke", "interrupt_running"):
        return refused("not_a_stop")
    # A former or current manager's stop: a member: signer that held manage
    # at some seq, its signature under any key it had; never the principal's
    # own key.
    if o["signer"] == o["principal"]:
        return refused("original_invalid", "service_key_signed")
    signer_id = o["signer"][len("member:"):]
    keys = [key for _, key in devices.keys_ever(signer_id)]
    if not keys:
        return refused("original_invalid", "unknown_signer")
    if not devices.was_manager(signer_id):
        return refused("original_invalid", "not_a_manager")
    message = enc([CONTROL_LABEL, jcs(o)])
    if not any(verify(key["alg"], b64u_decode(key["pub"]), osig, message) for key in keys):
        return refused("original_invalid", "bad_signature")
    v = control_verdict(k, ksig, devices)
    if v["verdict"] != "valid":
        return refused("copy_invalid", v["reason"])
    if not v["signer"].startswith("member:"):
        return refused("copy_invalid", "signed_by_principal")
    if k["record_id"] == o["record_id"]:
        return refused("same_record_id")
    mismatch, feed = rc_intent(o, k, c["candidate_feed_id"])
    if mismatch is not None:
        return refused(*mismatch)
    return {
        "original_record_id": o["record_id"], "copy_record_id": k["record_id"], "signer": v["signer"],
        "principal": k["principal"], "action": k["action"], "feed": feed,
    }


def check_resigned_copy(file, data, report, context):
    """Every case's answer derived here from the file's note (check_resigned_copy,
    host-work-v1 §11.1 condition (c)): the chain's entries, each valid to
    the device-list verifier on those before it; each record's jcs, signing
    input and signature by its test key, its parse and its verify_control
    verdict on each of the file's chains (the control vectors' reader and
    control_verdict); each case's refusal code and detail, or its copy,
    from the bytes (the strict reading, the action, the original's
    signature under its signer's keys from the list's history, the copy's
    verify_control verdict, the stop intent field by field); and each
    checker_passes case: the snapshot checker's answer (snapshot_answer,
    the control vectors' rules) consistent while the copy check refuses."""
    keys = context["keys"]
    mlog = context["membership_log"]
    by_label = {r["label"]: r for r in data["records"]}
    wires = {e["label"]: e["entry"] for e in data["entries"]}
    lists = {}

    def devices(chain):
        """The verifier's list after log L and the file's entries `chain`."""
        if tuple(chain) not in lists:
            lists[tuple(chain)] = device_list([v["entry"] for v in mlog["log"]] + [wires[label] for label in chain])
        return lists[tuple(chain)]

    def frozen(c):
        return report_list(c, data, mlog, VrList).frozen

    with report.case(file, "entries") as case:
        check_report_entries(case, data, mlog)
        case.equal(data["codes"], RC_CODES, "the codes in their order")
    chains = [e["on"] + [e["label"]] for e in data["entries"]]
    with report.case(file, "chains") as case:
        for chain in chains:
            case.check(devices(chain) is not None, f"L + {chain}: each entry valid on those before it")
    for rec in data["records"]:
        with report.case(file, f"record {rec['label']}") as case:
            wire = rec["record"]
            case.equal(sorted(wire), ["body", "sig"], "wire {body, sig}")
            text = jcs(wire["body"])
            case.equal(text, rec["jcs"], "jcs")
            name, part = rec["signed_with"].split("/")
            entry = keys.keys[name][part]
            case.check(
                verify(entry.get("alg", "ed25519"), keys.public(name, part), b64u_decode(wire["sig"]), enc([CONTROL_LABEL, text])),
                f"signed by {rec['signed_with']}",
            )
            try:
                body, sig = read_control_record(wire)
            except Refused as e:
                case.equal(e.code, rec.get("parse_error"), f"refused {e.code} by the strict reading")
                case.check("checks" not in rec, "no verdict for a record that doesn't read")
                continue
            case.check("parse_error" not in rec, "read by the strict reading")
            case.equal(enc([CONTROL_LABEL, text]).hex(), rec["signing_input_hex"], "signing input")
            case.equal([check["chain"] for check in rec["checks"]], [[]] + chains, "a verdict on L and on each of the file's chains")
            for check in rec["checks"]:
                derived = control_verdict(body, sig, devices(check["chain"]))
                derived.pop("key_seq", None)
                case.equal(dict(derived, chain=check["chain"]), check, f"verify_control on L + {check['chain']}")
    codes, fields, feeds = set(), set(), set()
    for c in data["cases"]:
        with report.case(file, f"case {c['label']}") as case:
            for key in ("original", "copy"):
                if key in c:
                    case.equal(c[f"{key}_json"], jcs(by_label[c[key]]["record"]), f"{key}_json is {c[key]}")
            got = rc_check(c, devices(c["chain"]), frozen(c))
            want = c["expect"] if "expect" in c else {k: c[k] for k in ("code", "detail") if k in c}
            case.equal(got, want, "the answer, derived from the bytes")
            if "code" in got:
                codes.add(got["code"])
                if got["code"] == "intent_mismatch":
                    fields.add(got["detail"])
            else:
                feeds.add(got["feed"])
    with report.case(file, "coverage") as case:
        case.equal(sorted(codes), sorted(RC_CODES), "every code")
        case.equal(sorted(fields), RC_INTENT_FIELDS, "each field of the stop intent mismatched once")
        case.equal(feeds, {"original", "candidate"}, "a copy on each feed")
    for p in data["checker_passes"]:
        with report.case(file, f"checker passes {p['label']}") as case:
            snap = dict(p["snapshot"], chain=p["chain"])
            lst = devices(p["chain"])

            def verdict(label):
                return control_verdict(*read_control_record(by_label[label]["record"]), lst)

            got = snapshot_answer(case, snap, by_label, verdict, lst)
            case.equal(got, snap["expect"], "the snapshot checker's answer")
            case.equal(got, {"consistent": True}, "consistent")
            pair = {
                "original_json": jcs(by_label[p["original"]]["record"]), "copy_json": jcs(by_label[p["copy"]]["record"]),
                "candidate_feed_id": p["candidate_feed_id"],
            }
            case.equal(rc_check(pair, lst, frozen(p)), {"code": p["code"], "detail": p["detail"]}, "the copy check refuses it")


# ----------------------------------------------- r9-vectors-station-binding

# A native manager's Station binding proof (delegated host-work III.5 (b);
# Atem's answer on #120 comment 7207827118, owner decision 2026-11-27: an
# unbind needs the same proof): the body is the Station's challenge, exactly.
SB_FIELDS = sorted([
    "type", "v", "action", "origin", "issuer", "subject", "auth_time", "account_id", "genesis_hash", "head",
    "signer", "expected_binding", "nonce", "issued_at", "expires_at",
])
SB_RECORD_FIELDS = ["binding_id", "owner", "state", "version"]
SB_LABEL = "atem-station-binding-v1"
SB_VERIFY_ORDER = [
    "malformed", "frozen", "wrong_account", "unknown_signer", "not_a_manager", "bad_signature", "stale_log", "fork",
    "challenge_mismatch", "expired",
]
SB_BUILD_ORDER = [
    "malformed", "frozen", "wrong_account", "origin_mismatch", "signer_mismatch", "unknown_signer", "not_a_manager",
    "stale_log", "fork", "binding_mismatch", "expired",
]
SB_LABELS = {
    "signed_under_verifier_report_label": VR_LABEL,
    "signed_under_signer_report_label": "atem-signer-report-v2",
    "signed_under_route_label": "atem-host-route-v1",
    "signed_under_sig_c_label": "atem-ch1-client-sig-v1",
    "signed_under_control_label": "atem-host-work-control-v1",
    "signed_under_entry_label": "atem-membership-entry-v1",
}


def sb_claim_ok(v):
    """An issuer, a subject or an owner: 1 to 256 bytes of printable ASCII."""
    return isinstance(v, str) and 1 <= len(v.encode()) <= 256 and all(0x21 <= ord(c) <= 0x7E for c in v)


def sb_expected_ok(o):
    """{state: never_bound} exactly, or a record in its state with its id,
    version and owner (owner in every recorded state: Atem's proposal,
    agreed with Astation)."""
    if not isinstance(o, dict):
        return False
    if o.get("state") == "never_bound":
        return sorted(o) == ["state"]
    return (
        sorted(o) == SB_RECORD_FIELDS and o["state"] in ("bound", "unbound", "released")
        and isinstance(o["binding_id"], str) and re.fullmatch(OPAQUE_ID, o["binding_id"]) is not None
        and vr_int(o["version"], 1) and sb_claim_ok(o["owner"])
    )


def sb_body(value):
    """A challenge, which is also a proof's body, as the file's note writes
    it: exactly the fifteen fields, each field's grammar, the per-action
    rules, its jcs within 4,096 bytes; raises Refused("malformed")."""
    if not isinstance(value, dict) or sorted(value) != SB_FIELDS or not sr_flat(value):
        raise Refused("malformed")
    if value["type"] != "atem-station-binding" or type(value["v"]) is not int or value["v"] != 1:
        raise Refused("malformed")
    head, signer, expected = value["head"], value["signer"], value["expected_binding"]
    ok = (
        value["action"] in ("bind", "transfer", "unbind")
        and relay_origin_ok(value["origin"])
        and sb_claim_ok(value["issuer"]) and sb_claim_ok(value["subject"])
        and vr_int(value["auth_time"])
        and isinstance(value["account_id"], str) and re.fullmatch(OPAQUE_ID, value["account_id"]) is not None
        and isinstance(value["genesis_hash"], str) and re.fullmatch(HEX64, value["genesis_hash"]) is not None
        and isinstance(head, dict) and sorted(head) == ["hash", "seq"] and vr_int(head["seq"], 1)
        and isinstance(head["hash"], str) and re.fullmatch(HEX64, head["hash"]) is not None
        and isinstance(signer, str) and signer.startswith("member:") and re.fullmatch(OPAQUE_ID, signer[7:]) is not None
        and sb_expected_ok(expected)
        and vr_b64u(value["nonce"], 32)
        and vr_int(value["issued_at"]) and vr_int(value["expires_at"])
    )
    if not ok or not 0 < value["expires_at"] - value["issued_at"] <= VR_MAX_LEASE_MS:
        raise Refused("malformed")
    if value["auth_time"] * 1000 > value["issued_at"]:
        raise Refused("malformed")
    state, subject = expected["state"], value["subject"]
    per_action = {
        "bind": state in ("never_bound", "unbound", "released"),
        "transfer": state == "bound" and subject != expected.get("owner"),
        "unbind": state == "bound" and subject == expected.get("owner"),
    }[value["action"]]
    if not per_action or len(jcs(value).encode()) > MAX_BODY_BYTES:
        raise Refused("malformed")
    return value


def read_sb_challenge(text):
    """StationBindingChallenge::parse: one strict parse of at most 4,096
    bytes, then the body's grammar."""
    return sb_body(vr_strict(text, VR_MAX_CHALLENGE_BYTES))


def read_sb_proof(text):
    """A proof as the shared core reads it: strict I-JSON within 16 KiB,
    exactly body and sig, the body a challenge. Returns (body, sig)."""
    value = vr_strict(text, VR_MAX_OBJECT_BYTES)
    if not isinstance(value, dict) or sorted(value) != ["body", "sig"]:
        raise Refused("malformed")
    try:
        sig = b64u_decode(value["sig"])
    except ValueError:
        raise Refused("malformed")
    return sb_body(value["body"]), sig


class SbList(VrList):
    """VrList, with a binding's signer: a current native member holding
    manage at this list's head (its roles as set_roles last left them)."""

    def manager_at_head(self, signer):
        """(alg, public key), or Refused (unknown_signer, not_a_manager)."""
        member = self.members.get(signer[len("member:"):])
        if member is None or member["standing"] != "active" or member["kind"] != "native":
            raise Refused("unknown_signer")
        if "manage" not in member["roles"]:
            raise Refused("not_a_manager")
        return member["auth_key"]["alg"], b64u_decode(member["auth_key"]["pub"])

    def on_chain(self, head):
        """at_head, or Refused (stale_log beyond the list, fork off it)."""
        if head["seq"] > len(self.hashes):
            raise Refused("stale_log")
        if self.hashes[head["seq"] - 1] != head["hash"]:
            raise Refused("fork")
        return head == self.head()


def sb_verify(text, lst, expected, now):
    """verify_station_binding, from the file's note: the first failure in
    the order of Atem's answer (#120 comment 7207827118, Atem's proposal,
    agreed with Astation, Atem #210 comment 7209922243), or the verified
    binding."""
    body, sig = read_sb_proof(text)
    if lst.frozen:
        raise Refused("frozen")
    if body["account_id"] != lst.account_id or body["genesis_hash"] != lst.genesis_hash:
        raise Refused("wrong_account")
    alg, public = lst.manager_at_head(body["signer"])
    if not verify(alg, public, sig, enc([SB_LABEL, jcs(body)])):
        raise Refused("bad_signature")
    at_head = lst.on_chain(body["head"])
    if jcs(body) != jcs(expected):
        raise Refused("challenge_mismatch")
    if now >= expected["expires_at"]:
        raise Refused("expired")
    return {
        "action": body["action"], "signer": body["signer"], "head": body["head"], "at_head": at_head,
        "account_id": body["account_id"], "genesis_hash": body["genesis_hash"], "issuer": body["issuer"],
        "subject": body["subject"], "auth_time": body["auth_time"], "expected_binding": body["expected_binding"],
        "nonce": body["nonce"], "expires_at": body["expires_at"],
    }


def sb_build(case, lst):
    """station_binding_request, from the file's note: the held body's jcs,
    or Refused. The challenge is read first, as the bindings' request reads
    the text it is handed."""
    signer, now, claims = case["signer"], case["now_ms"], case["expected"]
    challenge = read_sb_challenge(json.dumps(case["challenge"]))
    if not signer.startswith("member:") or re.fullmatch(OPAQUE_ID, signer[7:]) is None:
        raise Refused("malformed")
    station = vr_normalize(case["station"])
    if station is None:
        raise Refused("malformed")
    if sorted(claims) != ["auth_time", "issuer", "subject"] or not sb_claim_ok(claims["issuer"]) or not sb_claim_ok(claims["subject"]) or not vr_int(claims["auth_time"]):
        raise Refused("malformed")
    if lst.frozen:
        raise Refused("frozen")
    if challenge["account_id"] != lst.account_id or challenge["genesis_hash"] != lst.genesis_hash:
        raise Refused("wrong_account")
    if challenge["origin"] != station:
        raise Refused("origin_mismatch")
    if challenge["signer"] != signer:
        raise Refused("signer_mismatch")
    lst.manager_at_head(signer)
    lst.on_chain(challenge["head"])
    if any(challenge[k] != claims[k] for k in ("issuer", "subject", "auth_time")):
        raise Refused("binding_mismatch")
    if now >= challenge["expires_at"]:
        raise Refused("expired")
    return jcs(challenge)


def check_station_binding(file, data, report, context):
    """Every case's verdict derived here from the file's note: Astation's
    examples (each challenge read, its signing input's digest, both
    signatures under the posted keys, over that input only); the chain's
    entries; each challenge text read or refused; each proof's code in the
    order of Atem's answer (#120 comment 7207827118, Atem's proposal, agreed
    with Astation, Atem #210 comment 7209922243), or its verified fields,
    against log L and the case's
    chain, the valid proofs' jcs, signing input and signature by their
    signer's key; the builder's held bodies and refusals; and the immutable
    request's finishes, signed here (P-256 with a fresh nonce)."""
    keys = context["keys"]
    mlog = context["membership_log"]
    entries = {e["label"]: e for e in data["entries"]}
    with report.case(file, "external") as case:
        ext = data["external"]
        posted = {k["alg"]: b64u_decode(k["pub"]) for k in ext["public_keys"]}
        case.equal(sorted(posted), ["ed25519", "p256"], "an Ed25519 and a P-256 key")
        inputs = []
        for c in ext["cases"]:
            try:
                body = read_sb_challenge(json.dumps(c["challenge"]))
                case.check(True, f"{body['action']}: its challenge reads")
            except Refused as e:
                case.fail(f"a posted challenge refused: {e.code}")
                continue
            inputs.append(enc([SB_LABEL, jcs(body)]))
            case.equal(sha256(inputs[-1]).hex(), c["signing_input_sha256"], f"{body['action']}: the signing input's digest")
        case.equal(sorted(c["challenge"]["action"] for c in ext["cases"]), ["bind", "transfer", "unbind"], "one example of each action")
        for i, c in enumerate(ext["cases"]):
            for alg in ("ed25519", "p256"):
                sig = b64u_decode(c[f"{alg}_sig"])
                for j, message in enumerate(inputs):
                    case.equal(verify(alg, posted[alg], sig, message), i == j, f"case {i}'s {alg} signature over case {j}'s input")
                case.check(not verify(alg, posted[alg], sig, enc([VR_LABEL, jcs(c["challenge"])])), f"case {i}'s {alg} signature isn't a verifier report's")
    with report.case(file, "entries") as case:
        check_report_entries(case, data, mlog)
        desk = entries["SB7_add_desk"]["entry"]["body"]["member"]
        case.equal((desk["auth_key"]["alg"], b64u_decode(desk["auth_key"]["pub"])), ("ed25519", keys.public("dev-desk", "auth")), "dev-desk's Ed25519 key")
        case.check("manage" in desk["roles"], "dev-desk added with manage")
        case.equal(entries["SB7_set_roles_phone"]["entry"]["body"]["roles"], ["control", "view"], "dev-phone demoted")
        case.equal(jcs(entries["SB7_recovery_add_newmac"]["entry"]), jcs(next(v["entry"] for v in mlog["others"] if v["label"] == "R7")), "SB7_recovery_add_newmac is R7, byte for byte")

    def lst(c):
        return report_list(c, data, mlog, SbList)

    for c in data["challenges"]:
        with report.case(file, f"challenge {c['label']}") as case:
            try:
                case.equal(read_sb_challenge(c["text"]), c.get("fields"), "read, its fields")
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
    codes, actions = set(), set()
    for c in data["valid"] + data["invalid"]:
        with report.case(file, f"proof {c['label']}") as case:
            expected = read_sb_challenge(json.dumps(c["challenge"]))
            try:
                verified = sb_verify(c["proof"], lst(c), expected, c["now_ms"])
                case.equal(verified, c.get("expect"), "verified")
                actions.add(verified["action"])
                body = json.loads(c["proof"])["body"]
                case.equal(jcs(body), c["jcs"], "jcs")
                case.equal(enc([SB_LABEL, jcs(body)]).hex(), c["signing_input_hex"], "signing input")
                name, part = c["signed_with"].split("/")
                case.check(
                    verify(keys.keys[name][part]["alg"], keys.public(name, part), b64u_decode(json.loads(c["proof"])["sig"]), enc([SB_LABEL, jcs(body)])),
                    f"signed by {c['signed_with']}",
                )
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
                codes.add(e.code)
                proof = json.loads(c["proof"]) if e.code != "malformed" else None
                if c["label"] == "high_s_signature":
                    # A genuine malleation: S above n / 2, its low-S twin the
                    # signer's valid signature.
                    sig = b64u_decode(proof["sig"])
                    s_ = int.from_bytes(sig[32:], "big")
                    case.check(s_ > P256_N // 2, "S is high")
                    twin = sig[:32] + (P256_N - s_).to_bytes(32, "big")
                    case.check(verify("p256", keys.public("dev-phone", "auth"), twin, enc([SB_LABEL, jcs(proof["body"])])), "its low-S twin verifies")
                if c["label"] in SB_LABELS:
                    # A genuine relabel: the signature verifies over the other label.
                    other = SB_LABELS[c["label"]]
                    case.check(
                        verify("p256", keys.public("dev-phone", "auth"), b64u_decode(proof["sig"]), enc([other, jcs(proof["body"])])),
                        f"signed over {other}",
                    )
    with report.case(file, "coverage") as case:
        case.equal(sorted(codes), sorted(SB_VERIFY_ORDER), "every verifier code")
        case.equal(sorted(actions), ["bind", "transfer", "unbind"], "every action verifies")
        labels = {c["label"] for c in data["valid"] + data["invalid"]}
        for label in (
            "bind_p256_at_head", "bind_p256_at_ancestor", "bind_ed25519_at_head", "bind_ed25519_at_ancestor",
            "rebind_after_unbound", "rebind_after_released", "transfer_p256", "transfer_ed25519", "unbind_p256",
            "unbind_ed25519", "demoted_manager", "pending_recovery_subject", "high_s_signature",
            "unbound_without_owner", "released_without_owner", "transfer_to_the_current_owner", "unbind_by_another_account",
            "auth_time_after_issued_at", "lease_zero", "lease_over_30_seconds", "account_id_space",
        ) + tuple(SB_LABELS):
            case.check(label in labels, f"{label} present")
        mismatched = {c["label"] for c in data["invalid"] if c["code"] == "challenge_mismatch"}
        case.equal(len(mismatched), 16, "each challenge field against the stored challenge")
    build_codes = set()
    for c in data["builder"] + data["request"]:
        with report.case(file, f"builder {c['label']}") as case:
            try:
                case.equal(sb_build(c, lst(c)), c.get("body_json"), "the held body")
            except Refused as e:
                case.equal(e.code, c.get("code"), "refused")
                build_codes.add(e.code)
    with report.case(file, "builder coverage") as case:
        case.equal(sorted(build_codes), sorted(SB_BUILD_ORDER), "every builder code")
    for c in data["request"]:
        with report.case(file, f"request {c['label']}") as case:
            case.equal(c["sign_request"], {"purpose": "station_binding", "fresh_confirmation": True, "label": SB_LABEL}, "sign request")
            held = c["challenge"]
            name = c["key"].split("/")[0]
            signer_alg, signer_pub = keys.keys[name]["auth"]["alg"], keys.public(name, "auth")
            for f in c["finishes"]:
                over = held if f["over"] == "held" else dict(held, nonce=f["over"]["nonce"])
                sig = vr_sign(keys, f["signed_with"], enc([SB_LABEL, jcs(over)]))
                ok = verify(signer_alg, signer_pub, sig, enc([SB_LABEL, jcs(held)]))
                case.equal(ok, "code" not in f, f"{f['label']}: {'taken' if ok else 'refused'}")
                if not ok:
                    case.equal(f["code"], "bad_signature", f"{f['label']}: bad_signature")


# ------------------------------------------- host-work/requests-v1 (gates)

# The feature a host lists for each host-work op (host-work-v1 §1, §2, §11,
# designs/agent-workspaces.md §4, designs/agent-auth.md §3).
OP_FEATURES = {
    "host_profiles": "host.launch",
    "host_launch_query": "host.launch",
    "host_launch": "host.workspaces",
    "workspace_list": "host.workspaces",
    "workspace_browse": "host.workspaces",
    "workspace_delete": "host.workspaces",
    "host_agent_options": "host.agent_options",
    "host_launch_report": "host.agent_options",
    "host_launch_sign_in": "host.agent_options",
    "work_enqueue": "host.work",
    "work_query": "host.work",
    "work_cancel": "host.work",
    "reply_query": "host.reply",
    "work_interrupt": "host.work",
    "attachment_put": "host.attachments",
}


def request_available(data, features):
    """Whether a host listing `features` takes a request (its `data`): its
    op's feature, and each gated form's own: `host_launch` with `auth` or
    `model` also `host.agent_options`, `work_interrupt` with `rollback` also
    `host.interrupt_rollback` (owner decision 2026-12-15, for Astation's
    agreement)."""
    needs = {OP_FEATURES[data["op"]]}
    if data["op"] == "host_launch" and ("auth" in data or "model" in data):
        needs.add("host.agent_options")
    if data["op"] == "work_interrupt" and "rollback" in data:
        needs.add("host.interrupt_rollback")
    return needs <= set(features)


def check_host_work_gates(file, data, report):
    """host-work/requests-v1's `gates`: whether a host whose welcome lists
    `features` takes each named (valid) request case, recomputed from each
    op's feature and each gated form's own (`request_available`)."""
    with report.case(file, "gates") as case:
        cases = {c["name"]: c for c in data["cases"]}
        gates = data["gates"]
        for g in gates:
            case.check(sorted(g) == ["available", "features", "name", "request"], f"{g.get('name')}: exactly its fields")
        case.check(any(g["available"] for g in gates) and any(not g["available"] for g in gates), "both verdicts")
        for name, available in (("a_rollback_needs_host_interrupt_rollback", False), ("a_rollback_with_both", True)):
            case.check(any(g["name"] == name and g["available"] == available for g in gates), name)
        for g in gates:
            c = cases.get(g["request"])
            case.check(c is not None and c["valid"] and "message" in c, f"{g['name']}: a request read")
            if c is None or "message" not in c:
                continue
            case.check(isinstance(g["features"], list) and all(isinstance(f, str) for f in g["features"]), f"{g['name']}: features")
            case.equal(request_available(c["message"]["data"], g["features"]), g["available"], f"{g['name']}: available")


# ------------------------------------------- host-work/requests-v1 (task ops)

# The requests naming a task (host-work-v1 §4, §11.2).
TASK_OPS = ("work_query", "reply_query", "work_cancel", "work_interrupt")
OPAQUE_ID = r"[A-Za-z0-9._:-]{1,128}"
MAX_REQUEST_BYTES = 256 * 1024


def task_snapshot_ok(s):
    """A context snapshot a task carries (§4): memory or vault (a `result`
    kind is local only), exactly its fields, an opaque id, a version from 1,
    a text of at most 128 KiB without NUL whose SHA-256 is the digest."""
    return (
        isinstance(s, dict)
        and sorted(s) == ["digest", "id", "kind", "text", "version"]
        and s["kind"] in ("memory", "vault")
        and isinstance(s["id"], str) and re.fullmatch(OPAQUE_ID, s["id"]) is not None
        and safe_int(s["version"], 1)
        and isinstance(s["text"], str) and len(s["text"].encode()) <= 128 * 1024 and "\0" not in s["text"]
        and s["digest"] == sha256(s["text"].encode()).hex()
    )


def failed_detail_ok(d):
    """A failed launch's `detail` (host-work-v1 §3): 1-1024
    bytes, something besides White_Space, no control character and no Cf
    character."""
    import unicodedata

    return (
        isinstance(d, str)
        and 1 <= len(d.encode()) <= 1024
        and any(c not in WHITE_SPACE for c in d)
        and not any(unicodedata.category(c) in ("Cc", "Cf") for c in d)
    )


def host_target_ok(h):
    return (
        isinstance(h, dict)
        and sorted(h) == ["account_id", "atem_device_id", "host_trust_gen"]
        and all(isinstance(h[k], str) and re.fullmatch(OPAQUE_ID, h[k]) for k in ("account_id", "atem_device_id"))
        and safe_int(h["host_trust_gen"])
    )


def task_request_ok(text):
    """A whole request naming a task: strict JSON, then `reply_query` as
    host-work-v1 §4 writes it (exactly v, id, host, op and a UUID v4
    task_id), the others as designs/messages-and-tasks.md §4.2 does
    (`item_request_why`)."""
    try:
        message = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return False
    if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
        return False
    d = message["data"]
    if not isinstance(d, dict) or d.get("op") not in TASK_OPS:
        return False
    if d["op"] != "reply_query":
        return item_request_why(message) is None
    return (
        sorted(d) == sorted(["v", "id", "host", "op", "task_id"])
        and d["v"] == 1 and type(d["v"]) is int
        and is_uuid(d["id"], 4) and host_target_ok(d["host"]) and is_uuid(d["task_id"], 4)
    )


def channel_reply_ok(r):
    """A reply as `reply_query` returns it (§4 "Reply"), in any state (a
    receipt's answer is a submitted one, `receipt_why`): exactly its fields
    (`submitted_at` null, or omitted, before it is submitted), a lowercase
    UUID v5 `result_id`, a state, a SHA-256 hex digest, a text of at most
    16 KiB with no control character but newline and tab, 0-8 context
    snapshots (§4's) only once submitted, `submitted_at` exactly when
    submitted (a safe integer), and once `dropped` no text and no
    context."""
    if not isinstance(r, dict):
        return False
    keys = {"result_id", "state", "digest", "text", "context", "dropped"}
    if set(r) not in (keys, keys | {"submitted_at"}):
        return False
    import unicodedata

    text, context, at = r["text"], r["context"], r.get("submitted_at")
    return (
        is_uuid(r["result_id"], 5)
        and r["state"] in ("publishing", "submitted", "refused")
        and isinstance(r["digest"], str) and re.fullmatch(HEX64, r["digest"]) is not None
        and isinstance(text, str) and len(text.encode()) <= 16 * 1024
        and not any(unicodedata.category(c) == "Cc" and c not in "\n\t" for c in text)
        and isinstance(context, list) and len(context) <= 8
        and all(task_snapshot_ok(c) for c in context)
        and (r["state"] == "submitted" or context == [])
        and (r["state"] == "submitted") == (at is not None)
        and (at is None or safe_int(at))
        and type(r["dropped"]) is bool
        and (not r["dropped"] or text == "" and context == [])
    )


def reply_result_ok(r):
    """A `host_work_result` of kind `reply` (§7), as its data: no reply yet
    (`null`) or a reply."""
    return (
        isinstance(r, dict)
        and sorted(r) == ["attachment_gen", "channel_id", "host", "id", "op", "re", "result", "v"]
        and r["v"] == 1 and type(r["v"]) is int and r["op"] == "host_work_result"
        and all(is_uuid(r[k], 4) for k in ("id", "re", "attachment_gen"))
        and host_target_ok(r["host"])
        and isinstance(r["channel_id"], str) and r["channel_id"] != ""
        and isinstance(r["result"], dict) and sorted(r["result"]) == ["kind", "reply"] and r["result"]["kind"] == "reply"
        and (r["result"]["reply"] is None or channel_reply_ok(r["result"]["reply"]))
    )


def task_answer(request, result):
    """Whether a result (its data) answers a request naming a task: its `re`
    and host, then a reply naming the task's `result_id` (or none yet), or
    the task's status (`item_result_answers`)."""
    d, body = request["data"], result["result"]
    if d["op"] == "reply_query":
        return (
            result["re"] == d["id"] and result["host"] == d["host"] and body["kind"] == "reply"
            and (body["reply"] is None or body["reply"]["result_id"] == result_id_of(d["task_id"]))
        )
    return body["kind"] == "item" and item_result_answers(request, result)


def check_host_work_task_requests(file, data, report):
    """host-work/requests-v1's requests that name a task (§4, §11.2): each
    case's verdict recomputed from the rules as written there; its `item` and
    `reply` results'; and the `answers` cases' correlation, each result read
    first. The file's other cases are the Rust runner's and the binding
    suites'."""

    def op_of(c):
        m = c.get("message")
        return m["data"].get("op") if isinstance(m, dict) and isinstance(m.get("data"), dict) else None

    with report.case(file, "task requests") as case:
        cases = [c for c in data["cases"] if op_of(c) in TASK_OPS]
        for op in TASK_OPS:
            case.check(
                any(op_of(c) == op and not c["valid"] and is_uuid(c["message"]["data"]["task_id"], 5) for c in cases),
                f"{op}: a UUID v5 refused",
            )
        # `work_interrupt`'s `rollback` (owner decision 2026-12-15): read,
        # and refused naming the interrupted task itself.
        def rollback_of(c):
            return c["message"]["data"].get("rollback") if "message" in c else None

        case.check(any(op_of(c) == "work_interrupt" and c["valid"] and isinstance(rollback_of(c), dict) for c in cases), "work_interrupt: a rollback read")
        case.check(
            any(
                op_of(c) == "work_interrupt" and not c["valid"] and isinstance(rollback_of(c), dict)
                and rollback_of(c).get("task_id") == c["message"]["data"]["task_id"]
                for c in cases
            ),
            "work_interrupt: a rollback of the interrupted task itself refused",
        )
        case.check(any(c["name"] == "work_interrupt_rollback_null" and not c["valid"] and "raw" in c for c in data["cases"]), "work_interrupt: a rollback null refused")
        for c in cases:
            text = c["raw"] if "raw" in c else json.dumps(c["message"], ensure_ascii=False)
            case.equal(task_request_ok(text), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'} by §4 and §11.2's rules")
    with report.case(file, "item results") as case:
        items = [c for c in data["results"] if isinstance(c["result"].get("result"), dict) and c["result"]["result"].get("kind") == "item"]
        case.check(any(c["valid"] for c in items) and any(not c["valid"] for c in items), "both verdicts")
        for c in items:
            case.equal(item_response_why(c["result"]) is None, c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "reply results") as case:
        replies = [c for c in data["results"] if isinstance(c["result"].get("result"), dict) and c["result"]["result"].get("kind") == "reply"]
        for state in ("publishing", "submitted", "refused"):
            case.check(
                any(c["valid"] and c["result"]["result"]["reply"] and c["result"]["result"]["reply"]["state"] == state for c in replies),
                f"a {state} reply read",
            )
        case.check(any(c["valid"] and c["result"]["result"]["reply"]["dropped"] is True for c in replies), "a dropped reply read")
        for c in replies:
            case.equal(reply_result_ok(c["result"]), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "answers") as case:
        for c in data["answers"]:
            if c["request"]["data"].get("op") not in TASK_OPS:
                continue  # the workspaces' and agent options' checks'
            text = json.dumps(c["request"], ensure_ascii=False)
            case.check(task_request_ok(text), f"{c['name']}: its request reads")
            case.check(item_response_why(c["result"]) is None or reply_result_ok(c["result"]), f"{c['name']}: its result reads")
            case.equal(task_answer(c["request"], c["result"]), c["answers"], f"{c['name']}: answers")
        case.check(
            any(c["answers"] and c["request"]["data"]["op"] == "reply_query" and c["result"]["result"]["kind"] == "reply" and c["result"]["result"]["reply"] is not None for c in data["answers"]),
            "a task's reply answers its reply_query",
        )
        case.check(
            all(
                c["request"]["data"].get("op") in {*TASK_OPS, *WORKSPACE_OPS, "host_launch_query"} or agent_options_answer_case(c)
                for c in data["answers"]
            ),
            "every answers case checked",
        )

        case.check(
            any(c["answers"] and c["request"]["data"]["op"] == "work_query" for c in data["answers"]),
            "a task's status answers a work_query",
        )


# ------------------------------- host-work/requests-v1 (rollback refusals)

# The contract texts of a `work_interrupt` refused for its `rollback` part
# (host-work-v1 §11.2, "`rollback`"; agreed with Astation, #120
# 7808168877): the prefix, then why. A detail starting with the prefix
# tells a client that the same stop alone would be served.
ROLLBACK_REFUSED_PREFIX = "rollback task refused: "
ROLLBACK_REASONS = [
    "a rollback task can't be rolled back",
    "the task already has a rollback task",
]
# (case name, code, detail, whether the reader takes it as a rollback
# refusal): the host's rollback refusals, then the stop's own and near
# misses.
ROLLBACK_REFUSALS = [
    ("rollback_of_a_rollback", "forbidden", ROLLBACK_REFUSED_PREFIX + ROLLBACK_REASONS[0], True),
    ("already_rolled_back", "forbidden", ROLLBACK_REFUSED_PREFIX + ROLLBACK_REASONS[1], True),
    ("rollback_task_forbidden", "forbidden", ROLLBACK_REFUSED_PREFIX + "forbidden", True),
    ("queue_full", "busy", ROLLBACK_REFUSED_PREFIX + "the task queue is full", True),
    ("stop_refused_journal_halted", "busy", "journal halted; restart Atem", False),
    ("stop_refused_without_detail", "forbidden", "", False),
    ("a_reason_without_the_prefix", "forbidden", ROLLBACK_REASONS[1], False),
    ("the_prefix_in_another_case", "forbidden", "Rollback task refused: forbidden", False),
    ("the_prefix_without_its_space", "forbidden", "rollback task refused:forbidden", False),
]


def rollback_refused(detail):
    """Whether a `work_interrupt` refusal's `detail` refuses only its
    `rollback` part: it starts with the prefix, exactly."""
    return detail.startswith(ROLLBACK_REFUSED_PREFIX)


def check_host_work_rollback_refusals(file, data, report):
    """host-work/requests-v1's `rollback_refusals` (host-work-v1 §11.2):
    the contract texts, case to code, detail and verdict, exactly these;
    the verdict this checker's own reader gives; and each a session
    error's detail (at most 512 bytes, no control character)."""
    with report.case(file, "rollback refusals") as case:
        cases = data.get("rollback_refusals")
        if not case.check(isinstance(cases, list) and all(isinstance(c, dict) for c in cases), "a list of cases"):
            return
        got = [(c.get("name"), c.get("code"), c.get("detail"), c.get("rollback_refused")) for c in cases]
        case.equal(got, ROLLBACK_REFUSALS, "§11.2's contract texts, case to code, detail and verdict")
        case.check(
            all(
                set(c) == {"name", "case", "code", "detail", "rollback_refused"}
                and isinstance(c.get("case"), str) and c["case"]
                for c in cases
            ),
            "each case named, described and nothing else",
        )
        for name, code, detail, verdict in ROLLBACK_REFUSALS:
            case.equal(rollback_refused(detail), verdict, f"{name}: the reader's verdict")
            case.check(code in ("busy", "forbidden"), f"{name}: a host-work error code")
            case.check(
                len(detail.encode()) <= 512 and not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in detail),
                f"{name}: a session error's detail",
            )


# ----------------------------------------- host-work/requests-v1 (results)

SESSION_ID = r"ses-[a-z2-7]{12}"


def profiles_request_ok(text):
    """A whole `host_profiles` request (§3): exactly v 1, a UUID v4 id, the
    host and the op."""
    try:
        message = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return False
    if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
        return False
    d = message["data"]
    return (
        isinstance(d, dict) and sorted(d) == ["host", "id", "op", "v"] and d["op"] == "host_profiles"
        and d["v"] == 1 and type(d["v"]) is int and is_uuid(d["id"], 4) and host_target_ok(d["host"])
    )


def label_ok(label):
    """A label shown to people, as `runtime.toml` approves a profile's: 1-128
    bytes, no control character."""
    import unicodedata

    return isinstance(label, str) and 1 <= len(label.encode()) <= 128 and not any(unicodedata.category(c) == "Cc" for c in label)


def host_result_ok(r, kind, body_ok):
    """A `host_work_result` (§7) of `kind`, as its data, its body read by
    `body_ok` (the body's fields besides `kind`)."""
    return (
        isinstance(r, dict)
        and sorted(r) == ["attachment_gen", "channel_id", "host", "id", "op", "re", "result", "v"]
        and r["v"] == 1 and type(r["v"]) is int and r["op"] == "host_work_result"
        and all(is_uuid(r[k], 4) for k in ("id", "re", "attachment_gen"))
        and host_target_ok(r["host"])
        and isinstance(r["channel_id"], str) and r["channel_id"] != ""
        and isinstance(r["result"], dict) and r["result"].get("kind") == kind
        and body_ok(r["result"])
    )


def profiles_result_ok(r):
    """A `profiles` result (§3): at most 64 profiles of exactly id,
    revision, label and provider."""

    def body_ok(b):
        profiles = b.get("profiles")
        return (
            sorted(b) == ["kind", "profiles"] and isinstance(profiles, list) and len(profiles) <= 64
            and all(
                isinstance(p, dict) and sorted(p) == ["id", "label", "provider", "revision"]
                and isinstance(p["id"], str) and re.fullmatch(OPAQUE_ID, p["id"]) is not None
                and safe_int(p["revision"], 1) and label_ok(p["label"]) and p["provider"] in ("claude", "codex")
                for p in profiles
            )
        )

    return host_result_ok(r, "profiles", body_ok)


# --------------------------------------- host-work/requests-v1 (workspaces)

# Agent workspaces (`host.workspaces`, designs/agent-workspaces.md §4): a
# path is `{root, path}`, the root as the host configures it, the path
# relative to it; refs are branch or tag names only.
WORKSPACE_OPS = {"host_launch", "workspace_list", "workspace_browse", "workspace_delete"}
WORKSPACE_ID = r"ws-[a-z2-7]{12}"
MAX_ROOT_PATH_BYTES = 1024
MAX_BROWSE = 256
MAX_LIST = 256
MAX_ROOTS = 64
MAX_REPOS = 64
MAX_REF_PATTERNS = 64
MAX_WORKSPACE_SESSIONS = 64


def is_cc(c):
    return unicodedata.category(c) == "Cc"


def ws_id_ok(v):
    return isinstance(v, str) and re.fullmatch(WORKSPACE_ID, v) is not None


def ws_root_ok(v):
    """A root as configured: 1-1024 bytes, no control character."""
    return isinstance(v, str) and 1 <= len(v.encode()) <= MAX_ROOT_PATH_BYTES and not any(is_cc(c) for c in v)


def ws_rel_path_ok(v, allow_empty):
    """A path relative to a root, in its one form: at most 1024 bytes, no
    control character (C0 with NUL, DEL, C1), `/`-separated components none
    empty, `.` or `..`; "" (the root itself) only where allowed."""
    if not isinstance(v, str):
        return False
    if v == "":
        return allow_empty
    return (
        len(v.encode()) <= MAX_ROOT_PATH_BYTES
        and not any(is_cc(c) for c in v)
        and all(c not in ("", ".", "..") for c in v.split("/"))
    )


def ws_request_path_ok(v, allow_empty):
    """A path a request names (and the browse result that echoes it): a
    relative path with no hidden component, none starting with `.` (Atem's
    reading)."""
    return ws_rel_path_ok(v, allow_empty) and not any(c.startswith(".") for c in v.split("/"))


def ref_name_ok(v):
    """A branch or tag name as `git check-ref-format --allow-onelevel` takes
    it, and no leading `-`: 1-255 bytes; no `..`, `@{`, ASCII control,
    space, ~ ^ : ? * [ or backslash; not `@`, not ending in `.`; no empty
    component, none starting with `.` or ending in `.lock`."""
    if not isinstance(v, str) or not 1 <= len(v.encode()) <= 255:
        return False
    return (
        not v.startswith("-")
        and v != "@"
        and ".." not in v
        and "@{" not in v
        and not v.endswith(".")
        and not any(ord(c) < 0x20 or ord(c) == 0x7F or c in " ~^:?*[\\" for c in v)
        and all(c != "" and not c.startswith(".") and not c.endswith(".lock") for c in v.split("/"))
    )


def ref_pattern_ok(v):
    """`*`, an exact name, or `<prefix>/*` with a valid prefix."""
    if v == "*":
        return True
    if isinstance(v, str) and v.endswith("/*"):
        return ref_name_ok(v[:-2])
    return ref_name_ok(v)


def repo_key_ok(v):
    """A repo key (designs/groups.md section 3), the one rule: exactly
    what the shared core makes of some Git remote. So `<host>/<path>` with a
    host and a path, no `A`-`Z`, the path with no outer `/` and no `.git`
    ending, no control (Cc) or format (Cf) character, no White_Space and
    none of `@`, `:`, `?` and `#`; on this wire at most 1024 bytes."""
    if not isinstance(v, str) or len(v.encode()) > MAX_ROOT_PATH_BYTES or "/" not in v:
        return False
    host, path = v.split("/", 1)
    return (
        host != ""
        and path != ""
        and not path.startswith("/")
        and not path.endswith("/")
        and not path.endswith(".git")
        and not any("A" <= c <= "Z" or c in "@:?#" or c in WHITE_SPACE or is_control(c) or is_format(c) for c in v)
    )


def workspace_repo_ok(v):
    """A repo's name as the host reports it (its remote as Git spells it, or
    `local:<folder>`): 1-1024 bytes, no control character."""
    return isinstance(v, str) and 1 <= len(v.encode()) <= MAX_ROOT_PATH_BYTES and not any(is_cc(c) for c in v)


def repo_name_key(v):
    """The key of a repo's name, what is compared: `A`-`Z` lowercased when
    that is a repo key; any other name (`local:<folder>`) is its own."""
    key = ascii_lower(v)
    return key if repo_key_ok(key) else v


def git_ref_ok(r):
    """`{"branch": name}` or `{"tag": name}`, exactly one key."""
    return isinstance(r, dict) and len(r) == 1 and next(iter(r)) in ("branch", "tag") and ref_name_ok(next(iter(r.values())))


def create_ok(c):
    """`create`: its fields from root, path, name, repo, ref and branch,
    none null; root and path together (a non-empty request path) or
    neither; name only without them; repo and ref together or neither;
    branch only with them; name 1-64 bytes of [A-Za-z0-9._-] not starting
    with `.`."""
    if not isinstance(c, dict) or not set(c) <= {"root", "path", "name", "repo", "ref", "branch"}:
        return False
    if ("root" in c) != ("path" in c) or ("repo" in c) != ("ref" in c):
        return False
    if "branch" in c and "repo" not in c or "name" in c and "root" in c:
        return False
    if "root" in c and not (ws_root_ok(c["root"]) and ws_request_path_ok(c["path"], False)):
        return False
    if "repo" in c and not (repo_key_ok(c["repo"]) and git_ref_ok(c["ref"])):
        return False
    if "branch" in c and not ref_name_ok(c["branch"]):
        return False
    name = c.get("name")
    return name is None and "name" not in c or (
        isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name) is not None and not name.startswith(".")
    )


def workspace_spec_ok(w):
    """`host_launch`'s `workspace`: exactly `{id}`, `{root, path}` (a
    non-empty path) or `{create}`."""
    if not isinstance(w, dict):
        return False
    keys = sorted(w)
    if keys == ["id"]:
        return ws_id_ok(w["id"])
    if keys == ["path", "root"]:
        return ws_root_ok(w["root"]) and ws_request_path_ok(w["path"], False)
    if keys == ["create"]:
        return create_ok(w["create"])
    return False


def workspace_request_ok(text):
    """A whole `host_launch`, `workspace_list`, `workspace_browse` or
    `workspace_delete`: strict JSON, `{"type":"session","data":{...}}`, the
    op's exact fields, v 1, a UUID v4 id, the host, and the op's own rules
    (`host_launch`'s `workspace` required; `discard` only `true`)."""
    try:
        message = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return False
    if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
        return False
    d = message["data"]
    if not isinstance(d, dict) or d.get("op") not in WORKSPACE_OPS:
        return False
    if len(json.dumps(d, separators=(",", ":"), ensure_ascii=False).encode()) > MAX_REQUEST_BYTES:
        return False
    base = {"v", "id", "host", "op"}
    keys = set(d)
    if not base <= keys or not (d["v"] == 1 and type(d["v"]) is int and is_uuid(d["id"], 4) and host_target_ok(d["host"])):
        return False
    op = d["op"]
    if op == "host_launch":
        required = base | {"request_id", "profile_id", "profile_revision", "expires_at", "workspace"}
        return (
            required <= keys <= required | {"auth", "model", "group_id"}
            and is_uuid(d["request_id"], 4)
            and isinstance(d["profile_id"], str) and re.fullmatch(OPAQUE_ID, d["profile_id"]) is not None
            and safe_int(d["profile_revision"], 1)
            and safe_int(d["expires_at"])
            and workspace_spec_ok(d["workspace"])
            and ("auth" not in d or auth_mode_ok(d["auth"]))
            and ("model" not in d or model_name_ok(d["model"]))
            and ("group_id" not in d or is_uuid(d["group_id"], 4))
        )
    if op == "workspace_list":
        return (
            base <= keys <= base | {"root", "repo"}
            and ("root" not in d or ws_root_ok(d["root"]))
            and ("repo" not in d or workspace_repo_ok(d["repo"]))
        )
    if op == "workspace_browse":
        return keys == base | {"root", "path"} and ws_root_ok(d["root"]) and ws_request_path_ok(d["path"], True)
    return (
        base | {"request_id", "workspace_id"} <= keys <= base | {"request_id", "workspace_id", "discard"}
        and is_uuid(d["request_id"], 4)
        and ws_id_ok(d["workspace_id"])
        and ("discard" not in d or d["discard"] is True)
    )


def launch_query_ok(text):
    """A whole `host_launch_query`: strict JSON, `{"type":"session",
    "data":{...}}`, exactly v 1, a UUID v4 id, the host, the op and a UUID
    v4 request_id (the launch it asks about)."""
    try:
        message = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return False
    if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
        return False
    d = message["data"]
    return (
        isinstance(d, dict)
        and sorted(d) == ["host", "id", "op", "request_id", "v"]
        and d["op"] == "host_launch_query"
        and d["v"] == 1 and type(d["v"]) is int
        and is_uuid(d["id"], 4)
        and host_target_ok(d["host"])
        and is_uuid(d["request_id"], 4)
    )


def workspace_info_ok(w):
    """One workspace of a `workspaces` result: exactly its fields (ref,
    branch and reason omitted when absent, never null); a path under its
    root, never the root itself ("": a root is never a workspace, Atem's
    reading); a ref only on a created one, a branch only with a ref; at
    most 64 sessions sorted by id, each once; a reason whenever it
    failed."""
    required = {"id", "root", "path", "kind", "repo", "state", "sessions", "last_used", "dirty", "unpushed"}
    if not isinstance(w, dict) or not required <= set(w) <= required | {"ref", "branch", "reason"}:
        return False
    sessions = w["sessions"]
    if not isinstance(sessions, list) or len(sessions) > MAX_WORKSPACE_SESSIONS:
        return False
    if not all(isinstance(x, str) and re.fullmatch(SESSION_ID, x) is not None for x in sessions):
        return False
    reason = w.get("reason")
    return (
        ws_id_ok(w["id"])
        and ws_root_ok(w["root"])
        and ws_rel_path_ok(w["path"], False)
        and w["kind"] in ("existing", "created")
        and workspace_repo_ok(w["repo"])
        and w["state"] in ("preparing", "ready", "failed", "deleted")
        and ("ref" not in w or git_ref_ok(w["ref"]) and w["kind"] == "created")
        and ("branch" not in w or ref_name_ok(w["branch"]) and "ref" in w)
        and all(a.encode() < b.encode() for a, b in zip(sessions, sessions[1:]))
        and safe_int(w["last_used"])
        and type(w["dirty"]) is bool
        and type(w["unpushed"]) is bool
        and (
            "reason" not in w
            or isinstance(reason, str)
            and 1 <= len(reason.encode()) <= 1024
            and any(c not in WHITE_SPACE for c in reason)
            and not any(is_cc(c) for c in reason)
        )
        and (w["state"] != "failed" or "reason" in w)
    )


def workspaces_result_ok(r):
    """A `workspaces` result: at most 64 roots, each once; at most 64
    repos (exactly repo, a label, and 1-64 ref patterns, each once; never
    a url), sorted by their keys, each once; at most 256 workspaces sorted by id, each
    once; `more`, a boolean, true only with 256 workspaces."""

    def body_ok(b):
        if sorted(b) != ["kind", "more", "repos", "roots", "workspaces"] or type(b["more"]) is not bool:
            return False
        roots, repos, listed = b["roots"], b["repos"], b["workspaces"]
        if not (isinstance(roots, list) and isinstance(repos, list) and isinstance(listed, list)):
            return False
        if len(roots) > MAX_ROOTS or not all(ws_root_ok(x) for x in roots) or len(set(roots)) != len(roots):
            return False
        for repo in repos:
            if not (isinstance(repo, dict) and sorted(repo) == ["refs", "repo"] and isinstance(repo["repo"], str) and repo_key_ok(ascii_lower(repo["repo"]))):
                return False
            refs = repo["refs"]
            if not (isinstance(refs, list) and 1 <= len(refs) <= MAX_REF_PATTERNS and all(ref_pattern_ok(x) for x in refs)):
                return False
            if len(set(refs)) != len(refs):
                return False
        names = [ascii_lower(x["repo"]).encode() for x in repos]
        ids = [x["id"].encode() for x in listed if isinstance(x, dict) and isinstance(x.get("id"), str)]
        return (
            len(repos) <= MAX_REPOS
            and all(a < b for a, b in zip(names, names[1:]))
            and len(listed) <= MAX_LIST
            and (not b["more"] or len(listed) == MAX_LIST)
            and all(workspace_info_ok(x) for x in listed)
            and all(a < b for a, b in zip(ids, ids[1:]))
        )

    return host_result_ok(r, "workspaces", body_ok)


def browse_entry_ok(e):
    """A subdirectory: exactly name, git, in_use, and repo (exactly when
    it is a Git checkout) and workspace_id when known, never null; a name of
    1-255 bytes, no `/` or NUL, not starting with `.`."""
    required = {"name", "git", "in_use"}
    if not isinstance(e, dict) or not required <= set(e) <= required | {"repo", "workspace_id"}:
        return False
    name = e["name"]
    return (
        isinstance(name, str) and 1 <= len(name.encode()) <= 255
        and not name.startswith(".") and "/" not in name and not any(is_cc(c) for c in name)
        and type(e["git"]) is bool and type(e["in_use"]) is bool
        and ("repo" in e) == e["git"]
        and ("repo" not in e or workspace_repo_ok(e["repo"]))
        and ("workspace_id" not in e or ws_id_ok(e["workspace_id"]))
    )


def browse_result_ok(r):
    """A `browse` result: the root and path browsed (a request's path), at
    most 256 entries sorted by name (by bytes), each once; `more`, a
    boolean, true only with 256 entries."""

    def body_ok(b):
        if sorted(b) != ["entries", "kind", "more", "path", "root"] or not isinstance(b["entries"], list):
            return False
        entries = b["entries"]
        if type(b["more"]) is not bool or b["more"] and len(entries) != MAX_BROWSE:
            return False
        if len(entries) > MAX_BROWSE or not all(browse_entry_ok(e) for e in entries):
            return False
        names = [e["name"].encode() for e in entries]
        return ws_root_ok(b["root"]) and ws_request_path_ok(b["path"], True) and all(a < b for a, b in zip(names, names[1:]))

    return host_result_ok(r, "browse", body_ok)


def deleted_result_ok(r):
    """A `workspace_deleted` result: exactly its request_id (a UUID v4) and
    workspace_id."""

    def body_ok(b):
        return sorted(b) == ["kind", "request_id", "workspace_id"] and is_uuid(b["request_id"], 4) and ws_id_ok(b["workspace_id"])

    return host_result_ok(r, "workspace_deleted", body_ok)


def launch_result_ok(r):
    """A `launch` result (§3): exactly request_id, session_id, process_gen
    and state, and a `detail` only on a `failed` launch
    (`failed_detail_ok`), never `null` (agent
    workspaces, Stage 2: Atem's reading, for Astation)."""

    def body_ok(b):
        launch = b.get("launch")
        if sorted(b) != ["kind", "launch"] or not isinstance(launch, dict):
            return False
        keys = sorted(k for k in launch if k != "detail")
        return (
            keys == ["process_gen", "request_id", "session_id", "state"]
            and is_uuid(launch["request_id"], 4)
            and isinstance(launch["session_id"], str) and re.fullmatch(SESSION_ID, launch["session_id"]) is not None
            and is_uuid(launch["process_gen"], 4)
            and launch["state"] in ("starting", "started", "failed", "outcome_unknown")
            and ("detail" not in launch or (launch["state"] == "failed" and failed_detail_ok(launch["detail"])))
        )

    return host_result_ok(r, "launch", body_ok)


def workspace_answer(request, result):
    """Whether a result (its data) answers a workspace request: its `re` and
    host, then a `workspaces` result to a `workspace_list` (asked for a root
    or a repo, every workspace under that root or of that repo, by its key), a
    `browse` result of the directory asked, a `workspace_deleted` of the
    request and workspace asked, a `launch` of the launch asked."""
    d = request["data"]
    if result["re"] != d["id"] or result["host"] != d["host"]:
        return False
    body, op = result["result"], d["op"]
    if op == "workspace_list" and body["kind"] == "workspaces":
        return all(
            ("root" not in d or w["root"] == d["root"])
            and ("repo" not in d or repo_name_key(w["repo"]) == repo_name_key(d["repo"]))
            for w in body["workspaces"]
        )
    if op == "workspace_browse" and body["kind"] == "browse":
        return body["root"] == d["root"] and body["path"] == d["path"]
    if op == "workspace_delete" and body["kind"] == "workspace_deleted":
        return body["request_id"] == d["request_id"] and body["workspace_id"] == d["workspace_id"]
    if op in ("host_launch", "host_launch_query") and body["kind"] == "launch":
        return body["launch"]["request_id"] == d["request_id"]
    return False


def check_host_work_workspaces(file, data, report):
    """host-work/requests-v1's agent workspaces (`host.workspaces`): every
    `host_launch` (a workspace required: the launches without one refused),
    `workspace_list`, `workspace_browse` and `workspace_delete` case; every
    `workspaces`, `browse` and `workspace_deleted` result; and the
    correlation of each `answers` case about them, its request and result
    read first. Each verdict recomputed from the rules above."""

    def op_of(c):
        m = c.get("message")
        return m["data"].get("op") if isinstance(m, dict) and isinstance(m.get("data"), dict) else None

    def text_of(c):
        return c["raw"] if "raw" in c else json.dumps(c["message"], ensure_ascii=False)

    with report.case(file, "workspace requests") as case:
        cases = [c for c in data["cases"] if op_of(c) in WORKSPACE_OPS or any(op in c.get("raw", "") for op in WORKSPACE_OPS)]
        launches = [c for c in cases if op_of(c) == "host_launch"]
        case.check(all(not c["valid"] for c in launches if "workspace" not in c["message"]["data"]), "a launch without a workspace refused")
        for form in (["id"], ["path", "root"], ["create"]):
            case.check(
                any(c["valid"] and sorted(c["message"]["data"]["workspace"]) == form for c in launches),
                f"a launch into a workspace {form} read",
            )
        for op in sorted(WORKSPACE_OPS - {"host_launch"}):
            case.check(any(op_of(c) == op and c["valid"] for c in cases), f"{op}: read")
            case.check(any(op_of(c) == op and not c["valid"] for c in cases), f"{op}: refused")
        paths = [c["message"]["data"]["workspace"].get("path") for c in launches if isinstance(c["message"]["data"].get("workspace"), dict)]
        for component, what in ((".", "a `.` component"), (".ssh", "a hidden component")):
            case.check(
                any(isinstance(p, str) and component in p.split("/") for p in paths)
                and all(not c["valid"] for c in launches if isinstance(c["message"]["data"].get("workspace"), dict) and isinstance(c["message"]["data"]["workspace"].get("path"), str) and component in c["message"]["data"]["workspace"]["path"].split("/")),
                f"a launch path with {what} refused",
            )
        # A repo is a repo key by the one rule (designs/groups.md section
        # 3), within this wire's 1024 bytes: each shape here, read or
        # refused as that rule says.
        repos = {
            c["message"]["data"]["workspace"]["create"]["repo"]: c["valid"]
            for c in launches
            if isinstance(c["message"]["data"].get("workspace"), dict)
            and isinstance(c["message"]["data"]["workspace"].get("create"), dict)
            and isinstance(c["message"]["data"]["workspace"]["create"].get("repo"), str)
            and sorted(c["message"]["data"]["workspace"]["create"]) == ["ref", "repo"]
            and c["message"]["data"]["workspace"]["create"]["ref"] == {"branch": "main"}
        }
        for what, shape, valid in (
            ("with `@` after the host", lambda r: "@" in r.split("/", 1)[-1] and ":" not in r, False),
            ("with `:` after the host", lambda r: ":" in r.split("/", 1)[-1] and "@" not in r, False),
            ("with `?`", lambda r: "?" in r, False),
            ("with `#`", lambda r: "#" in r, False),
            ("ending in `.git`", lambda r: r.endswith(".git") and "@" not in r, False),
            ("with an outer `/` in its path", lambda r: "//" in r, False),
            ("with White_Space", lambda r: any(ch in WHITE_SPACE for ch in r), False),
            ("with a format character", lambda r: any(is_format(ch) for ch in r), False),
            ("of 1025 bytes", lambda r: len(r.encode()) == MAX_ROOT_PATH_BYTES + 1, False),
            ("of 1024 bytes", lambda r: len(r.encode()) == MAX_ROOT_PATH_BYTES, True),
            ("outside ASCII", lambda r: any(ord(ch) > 0x9F and ch not in WHITE_SPACE and not is_format(ch) for ch in r), True),
        ):
            found = [v for r, v in repos.items() if shape(r)]
            case.check(found and all(v == valid for v in found), f"a repo {what} {'read' if valid else 'refused'}")
        for c in cases:
            case.equal(workspace_request_ok(text_of(c)), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "workspace results") as case:
        readers = {"workspaces": workspaces_result_ok, "browse": browse_result_ok, "workspace_deleted": deleted_result_ok}
        results = [c for c in data["results"] if isinstance(c["result"].get("result"), dict) and c["result"]["result"].get("kind") in readers]
        case.check(any(c["valid"] and len(c["result"]["result"]["workspaces"]) == MAX_LIST for c in results if c["name"].startswith("workspaces_")), "256 workspaces read")
        case.check(any(not c["valid"] and isinstance(c["result"]["result"].get("workspaces"), list) and len(c["result"]["result"]["workspaces"]) == MAX_LIST + 1 for c in results), "257 workspaces refused")
        case.check(any(c["valid"] and len(c["result"]["result"]["entries"]) == MAX_BROWSE for c in results if c["result"]["result"]["kind"] == "browse"), "256 entries read")
        case.check(any(not c["valid"] and isinstance(c["result"]["result"].get("entries"), list) and len(c["result"]["result"]["entries"]) == MAX_BROWSE + 1 for c in results), "257 entries refused")
        # A root is never a workspace (Atem's reading): a workspace listed
        # at a root itself ("") is refused; a browse of the root itself
        # still reads (its answer, below).
        case.check(
            any(
                not c["valid"]
                and c["result"]["result"]["kind"] == "workspaces"
                and any(isinstance(w, dict) and w.get("path") == "" for w in c["result"]["result"].get("workspaces", []))
                for c in results
            ),
            "a workspace at a root itself refused",
        )
        for kind in ("workspaces", "browse"):
            case.check(any(c["valid"] and c["result"]["result"]["kind"] == kind and c["result"]["result"]["more"] is True for c in results), f"a cut {kind} result read")
            case.check(any(not c["valid"] and c["result"]["result"]["kind"] == kind and "more" not in c["result"]["result"] for c in results), f"a {kind} result without more refused")
        for c in results:
            reader = readers[c["result"]["result"]["kind"]]
            case.equal(reader(c["result"]), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "launch results") as case:
        launches = [c for c in data["results"] if isinstance(c["result"].get("result"), dict) and c["result"]["result"].get("kind") == "launch"]

        def launch_of(c):
            return c["result"]["result"].get("launch") if isinstance(c["result"]["result"].get("launch"), dict) else {}

        detail = [c for c in launches if "detail" in launch_of(c)]
        case.check(any(c["valid"] and launch_of(c).get("state") == "failed" and "detail" not in launch_of(c) for c in launches), "a failed launch without a detail read")
        case.check(any(c["valid"] and launch_of(c).get("state") == "failed" for c in detail), "a failed launch with its detail read")
        case.check(any(c["valid"] and isinstance(launch_of(c)["detail"], str) and len(launch_of(c)["detail"].encode()) == 1024 for c in detail), "a detail of 1024 bytes read")
        case.check(any(not c["valid"] and isinstance(launch_of(c)["detail"], str) and len(launch_of(c)["detail"].encode()) == 1025 for c in detail), "a detail of 1025 bytes refused")
        case.check(any(c["valid"] and isinstance(launch_of(c)["detail"], str) and len(launch_of(c)["detail"]) < 1024 and len(launch_of(c)["detail"].encode()) == 1024 for c in detail), "a multibyte detail of 1024 bytes read")
        case.check(any(not c["valid"] and isinstance(launch_of(c)["detail"], str) and len(launch_of(c)["detail"]) == 1024 and len(launch_of(c)["detail"].encode()) == 1025 for c in detail), "a detail of 1024 characters and 1025 bytes refused (counted in bytes)")
        case.check(any(not c["valid"] and isinstance(launch_of(c)["detail"], str) and any(ord(ch) < 0x20 for ch in launch_of(c)["detail"]) for c in detail), "a detail with a control character refused")
        case.check(any(not c["valid"] and launch_of(c)["detail"] is None for c in detail), "a null detail refused")
        for state in ("starting", "started", "outcome_unknown"):
            case.check(any(not c["valid"] and launch_of(c).get("state") == state for c in detail), f"a detail on a {state} launch refused")
        for c in launches:
            case.equal(launch_result_ok(c["result"]), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "workspace answers") as case:
        answers = [c for c in data["answers"] if c["request"]["data"].get("op") in WORKSPACE_OPS | {"host_launch_query"} and not agent_options_answer_case(c)]
        case.check(
            any(c["answers"] and c["result"]["result"]["kind"] == "browse" and c["result"]["result"]["path"] == "" for c in answers),
            "a browse of a root itself answers",
        )
        for kind in ("workspaces", "browse", "workspace_deleted"):
            case.check(any(c["answers"] and c["result"]["result"]["kind"] == kind for c in answers), f"a {kind} result answers")
            case.check(any(not c["answers"] and c["result"]["result"]["kind"] == kind for c in answers), f"a {kind} result that doesn't answer")
        for c in answers:
            text = json.dumps(c["request"], ensure_ascii=False)
            case.check(workspace_request_ok(text) or launch_query_ok(text), f"{c['name']}: its request reads")
            case.check(
                any(reader(c["result"]) for reader in (workspaces_result_ok, browse_result_ok, deleted_result_ok, launch_result_ok)),
                f"{c['name']}: its result reads",
            )
            case.equal(workspace_answer(c["request"], c["result"]), c["answers"], f"{c['name']}: answers")


# ----------------------------------- host-work/requests-v1 (agent options)

# Agent sign-in modes and models (`host.agent_options`, designs/agent-auth.md
# §3, §4; the `credentials` mode, e2e-encryption.md "The `credentials` launch
# mode": its check `key`, four refusals of its own beside `no_key`, and
# `codex_args` for Codex's arguments that would take it past the key proxy).
AGENT_OPTIONS_OPS = {"host_agent_options", "host_launch_report", "host_launch_sign_in"}
AGENT_OPTIONS_KINDS = {"agent_options", "launch_report"}
AUTH_MODES = {"env", "oauth", "none", "credentials"}
AUTH_CHECKS = {"pending", "key", "signed_in", "signing_in", "not_checked", "refused"}
LAUNCH_REFUSALS = {
    "no_key", "settings_key", "settings_args", "codex_args", "sign_in_failed", "sign_in_expired", "sign_in_link_rejected",
    "sign_in_canceled", "cred_locked", "cred_no_grant", "cred_integrity", "cred_unavailable",
}
SIGN_IN_DOMAINS = {"claude": {"claude.ai", "console.anthropic.com", "platform.claude.com"}, "codex": {"auth.openai.com"}}
SIGN_IN_KINDS = {"claudeai", "console", "sso"}
SIGN_IN_STATES = {"choose", "opening", "open", "verifying"}
MODEL_NAME = r"[A-Za-z0-9._:/@\[\]-]{1,128}"
MAX_MODELS = 32
MAX_OPTIONS = 64
MAX_SIGN_IN_CODE_BYTES = 4096
# Atem's reading: the contract bounds neither.
MAX_SIGN_IN_URL_BYTES = 4096
MAX_USER_CODE_BYTES = 64


def auth_mode_ok(m):
    return isinstance(m, str) and m in AUTH_MODES


def model_name_ok(m):
    return isinstance(m, str) and re.fullmatch(MODEL_NAME, m) is not None


def printable_ascii(text):
    return isinstance(text, str) and all("!" <= c <= "~" for c in text)


def distinct_strings(items, ok):
    return isinstance(items, list) and all(ok(i) for i in items) and len(set(items)) == len(items)


def agent_option_ok(o):
    """One profile of an `agent_options` result: exactly profile_id,
    profile_revision, auth (1-3 distinct modes, `["none"]` for a profile
    without `auth`) and models (0-32 distinct model names), and `model`, the
    default, only when one of `models`."""
    required = {"profile_id", "profile_revision", "auth", "models"}
    if not isinstance(o, dict) or not required <= set(o) <= required | {"model"}:
        return False
    return (
        isinstance(o["profile_id"], str) and re.fullmatch(OPAQUE_ID, o["profile_id"]) is not None
        and safe_int(o["profile_revision"], 1)
        and distinct_strings(o["auth"], auth_mode_ok) and len(o["auth"]) >= 1
        and distinct_strings(o["models"], model_name_ok) and len(o["models"]) <= MAX_MODELS
        and ("model" not in o or (model_name_ok(o["model"]) and o["model"] in o["models"]))
    )


def agent_options_result_ok(r):
    """An `agent_options` result: at most 64 options, each valid, each
    profile once, in the host's `host_profiles` order (so not sorted)."""

    def body_ok(b):
        options = b.get("options")
        return (
            sorted(b) == ["kind", "options"] and isinstance(options, list) and len(options) <= MAX_OPTIONS
            and all(agent_option_ok(o) for o in options)
            and len({o["profile_id"] for o in options}) == len(options)
        )

    return host_result_ok(r, "agent_options", body_ok)


def sign_in_url_host(url):
    """A sign-in link's host: printable ASCII of at most 4096 bytes,
    `https://`, then up to the first `/`, `?` or `#`. A port or userinfo
    stays in it, so it never equals a listed domain."""
    if not printable_ascii(url) or len(url) > MAX_SIGN_IN_URL_BYTES or not url.startswith("https://"):
        return None
    return re.split(r"[/?#]", url[len("https://"):], maxsplit=1)[0] or None


def sign_in_ok(s):
    """A sign-in in progress (§4): `kinds` (1-3 distinct, Claude only)
    exactly in `choose`; `url`, `domain` and `code` exactly in `open`, the
    domain on the provider's list and the URL's exact host; `user_code`
    exactly with `code: "none"`; `expires_at` always."""
    fields = {"provider", "state", "kinds", "url", "domain", "code", "user_code", "expires_at"}
    if not isinstance(s, dict) or not {"provider", "state", "expires_at"} <= set(s) <= fields:
        return False
    provider, state = s["provider"], s["state"]
    if not (isinstance(provider, str) and provider in SIGN_IN_DOMAINS and isinstance(state, str) and state in SIGN_IN_STATES):
        return False
    is_open = state == "open"
    kinds = s.get("kinds")
    user_code = s.get("user_code")
    return (
        safe_int(s["expires_at"])
        and ("kinds" in s) == (state == "choose")
        and ("kinds" not in s or (provider == "claude" and distinct_strings(kinds, lambda k: isinstance(k, str) and k in SIGN_IN_KINDS) and len(kinds) >= 1))
        and ("code" in s) == is_open
        and ("code" not in s or s["code"] in ("required", "none"))
        and ("user_code" in s) == (s.get("code") == "none")
        and ("user_code" not in s or (printable_ascii(user_code) and 1 <= len(user_code) <= MAX_USER_CODE_BYTES))
        and ("url" in s) == is_open
        and ("domain" in s) == is_open
        and (not is_open or (isinstance(s["domain"], str) and s["domain"] in SIGN_IN_DOMAINS[provider] and sign_in_url_host(s["url"]) == s["domain"]))
    )


def launch_report_result_ok(r):
    """A `launch_report` result: exactly request_id and auth (`mode` and
    `check`), `model` optional, `refusal` exactly with `check: "refused"`
    and `sign_in` exactly with `check: "signing_in"`."""

    def body_ok(b):
        rep = b.get("report")
        required = {"request_id", "auth"}
        if sorted(b) != ["kind", "report"] or not isinstance(rep, dict) or not required <= set(rep) <= required | {"model", "refusal", "sign_in"}:
            return False
        a = rep["auth"]
        if not (isinstance(a, dict) and sorted(a) == ["check", "mode"] and auth_mode_ok(a["mode"]) and isinstance(a["check"], str) and a["check"] in AUTH_CHECKS):
            return False
        return (
            is_uuid(rep["request_id"], 4)
            and ("model" not in rep or model_name_ok(rep["model"]))
            and ("refusal" in rep) == (a["check"] == "refused")
            and ("refusal" not in rep or (isinstance(rep["refusal"], str) and rep["refusal"] in LAUNCH_REFUSALS))
            and ("sign_in" in rep) == (a["check"] == "signing_in")
            and ("sign_in" not in rep or sign_in_ok(rep["sign_in"]))
        )

    return host_result_ok(r, "launch_report", body_ok)


def sign_in_code_ok(code):
    """1-4096 bytes, no White_Space and no control character."""
    return (
        isinstance(code, str) and 1 <= len(code.encode()) <= MAX_SIGN_IN_CODE_BYTES
        and not any(c in WHITE_SPACE or unicodedata.category(c) == "Cc" for c in code)
    )


def agent_options_request_ok(text):
    """A whole `host_agent_options`, `host_launch_report` or
    `host_launch_sign_in`: strict JSON, the op's exact fields, v 1, a UUID
    v4 id, the host; a UUID v4 `request_id`; a sign-in's `start` with
    exactly its `kind`, `code` with exactly its code, `cancel` with
    neither."""
    try:
        message = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return False
    if not isinstance(message, dict) or sorted(message) != ["data", "type"] or message["type"] != "session":
        return False
    d = message["data"]
    if not isinstance(d, dict) or not isinstance(d.get("op"), str) or d["op"] not in AGENT_OPTIONS_OPS:
        return False
    if len(json.dumps(d, separators=(",", ":"), ensure_ascii=False).encode()) > MAX_REQUEST_BYTES:
        return False
    base = {"v", "id", "host", "op"}
    keys = set(d)
    if not base <= keys or not (d["v"] == 1 and type(d["v"]) is int and is_uuid(d["id"], 4) and host_target_ok(d["host"])):
        return False
    if d["op"] == "host_agent_options":
        return keys == base
    if "request_id" not in d or not is_uuid(d["request_id"], 4):
        return False
    if d["op"] == "host_launch_report":
        return keys == base | {"request_id"}
    extra = keys - base - {"request_id", "action"}
    action = d.get("action")
    if action == "start":
        return extra == {"kind"} and isinstance(d["kind"], str) and d["kind"] in SIGN_IN_KINDS
    if action == "code":
        return extra == {"code"} and sign_in_code_ok(d["code"])
    return action == "cancel" and not extra


def agent_options_answer_case(c):
    return c["request"]["data"].get("op") in AGENT_OPTIONS_OPS or c["result"]["result"].get("kind") in AGENT_OPTIONS_KINDS


def agent_options_answer(request, result):
    """Whether a result answers: its `re` and host, then `agent_options` to
    `host_agent_options`, and a `launch_report` of the launch asked to
    `host_launch_report` or `host_launch_sign_in`."""
    d = request["data"]
    if result["re"] != d["id"] or result["host"] != d["host"]:
        return False
    body, op = result["result"], d["op"]
    if op == "host_agent_options":
        return body["kind"] == "agent_options"
    if op in ("host_launch_report", "host_launch_sign_in"):
        return body["kind"] == "launch_report" and body["report"]["request_id"] == d["request_id"]
    return False


def check_host_work_agent_options(file, data, report):
    """host-work/requests-v1's agent sign-in modes and models: every
    `host_agent_options`, `host_launch_report` and `host_launch_sign_in`
    case (`host_launch`'s `auth` and `model` are read with the workspace
    requests), every `agent_options` and `launch_report` result, and the
    correlation of each `answers` case about them. Each verdict recomputed
    from the rules above."""

    def data_of(c):
        m = c.get("message")
        return m["data"] if isinstance(m, dict) and isinstance(m.get("data"), dict) else {}

    with report.case(file, "agent options requests") as case:
        cases = [c for c in data["cases"] if data_of(c).get("op") in AGENT_OPTIONS_OPS]
        case.check(not any("raw" in c and any(op in c["raw"] for op in AGENT_OPTIONS_OPS) for c in data["cases"]), "every case a message")
        for op in sorted(AGENT_OPTIONS_OPS):
            case.check(any(data_of(c)["op"] == op and c["valid"] for c in cases), f"{op}: read")
            case.check(any(data_of(c)["op"] == op and not c["valid"] for c in cases), f"{op}: refused")
        for action in ("start", "code", "cancel"):
            case.check(any(c["valid"] and data_of(c).get("action") == action for c in cases), f"a sign-in {action} read")
        launches = [c for c in data["cases"] if data_of(c).get("op") == "host_launch"]
        for mode in sorted(AUTH_MODES):
            case.check(any(c["valid"] and data_of(c).get("auth") == mode for c in launches), f"a launch with auth {mode} read")
        for mode in ("native", "default"):
            case.check(any(not c["valid"] and data_of(c).get("auth") == mode for c in launches), f"a launch with auth {mode} refused")
        for field in ("auth", "model"):
            case.check(any(not c["valid"] and field in data_of(c) and data_of(c)[field] is None for c in launches), f"a launch's {field} null refused")
        case.check(any(c["valid"] and "model" in data_of(c) for c in launches), "a launch with a model read")
        for c in cases:
            text = json.dumps(c["message"], ensure_ascii=False)
            case.equal(agent_options_request_ok(text), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "agent options results") as case:
        readers = {"agent_options": agent_options_result_ok, "launch_report": launch_report_result_ok}
        results = [c for c in data["results"] if isinstance(c["result"].get("result"), dict) and c["result"]["result"].get("kind") in readers]
        options = [c["result"]["result"].get("options") for c in results if c["result"]["result"]["kind"] == "agent_options"]
        case.check(
            any(c["valid"] and any(o.get("auth") == ["none"] for o in c["result"]["result"]["options"]) for c in results if c["result"]["result"]["kind"] == "agent_options"),
            "a profile without modes listed as none",
        )
        case.check(any(isinstance(os_, list) and any(isinstance(o, dict) and o.get("auth") == [] for o in os_) for os_ in options), "an empty auth list present")
        reports = [c for c in results if c["result"]["result"]["kind"] == "launch_report"]
        modes = lambda c: c["result"]["result"]["report"].get("auth", {}) if isinstance(c["result"]["result"].get("report"), dict) else {}
        case.check(any(c["valid"] and modes(c) == {"mode": "none", "check": "not_checked"} for c in reports), "a none report not checked read")
        # The agent's arguments passing --settings have their own refusal in
        # every mode, apart from a key found in settings.
        for mode in sorted(AUTH_MODES):
            case.check(
                any(c["valid"] and modes(c) == {"mode": mode, "check": "refused"} and c["result"]["result"]["report"].get("refusal") == "settings_args" for c in reports),
                f"a {mode} report refused settings_args read",
            )
        # Codex's arguments that would take it past the key proxy: the
        # `credentials` mode's own refusal.
        case.check(
            any(c["valid"] and modes(c) == {"mode": "credentials", "check": "refused"} and c["result"]["result"]["report"].get("refusal") == "codex_args" for c in reports),
            "a credentials report refused codex_args read",
        )
        # A Codex profile approving `credentials` (its OpenAI key through the
        # key proxy) is listed as any other.
        case.check(
            any(
                c["valid"] and any(o.get("profile_id", "").startswith("codex") and "credentials" in o.get("auth", []) for o in c["result"]["result"]["options"])
                for c in results
                if c["result"]["result"]["kind"] == "agent_options"
            ),
            "a codex profile with credentials listed",
        )
        case.check(any(not c["valid"] and modes(c).get("mode") == "default" for c in reports), "a mode default refused")
        for state in sorted(SIGN_IN_STATES):
            case.check(
                any(c["valid"] and isinstance(c["result"]["result"]["report"].get("sign_in"), dict) and c["result"]["result"]["report"]["sign_in"].get("state") == state for c in reports),
                f"a sign-in {state} read",
            )
        for c in results:
            reader = readers[c["result"]["result"]["kind"]]
            case.equal(reader(c["result"]), c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
    with report.case(file, "agent options answers") as case:
        answers = [c for c in data["answers"] if agent_options_answer_case(c)]
        for op in sorted(AGENT_OPTIONS_OPS):
            case.check(any(c["answers"] and c["request"]["data"]["op"] == op for c in answers), f"{op}: answered")
        case.check(any(not c["answers"] and c["request"]["data"]["op"] not in AGENT_OPTIONS_OPS for c in answers), "a new kind to an older request answers nothing")
        for c in answers:
            text = json.dumps(c["request"], ensure_ascii=False)
            case.check(agent_options_request_ok(text) or workspace_request_ok(text) or profiles_request_ok(text), f"{c['name']}: its request reads")
            case.check(
                any(reader(c["result"]) for reader in (agent_options_result_ok, launch_report_result_ok, launch_result_ok, profiles_result_ok)),
                f"{c['name']}: its result reads",
            )
            case.equal(agent_options_answer(c["request"], c["result"]), c["answers"], f"{c['name']}: answers")


# ------------------------------- host-work/requests-v1 (session groups)

# The two contract texts of a refused `host_launch` (designs/groups.md §4),
# each `forbidden`.
NAME_A_GROUP = "the workspace is in several groups; name one"
NOT_IN_THAT_GROUP = "the workspace isn't in that group"


def check_host_work_launch_digests(file, data, report):
    """host-work/requests-v1's `host_launch` cases with a `digest`: the
    SHA-256 of the JCS of the request's data without v, op, id and
    request_id (host-work-v1 §3), `group_id` in it when there is one."""
    with report.case(file, "launch digests") as case:
        launches = [c for c in data["cases"] if "digest" in c and c.get("message", {}).get("data", {}).get("op") == "host_launch"]
        for c in launches:
            asked = {k: v for k, v in c["message"]["data"].items() if k not in ("v", "op", "id", "request_id")}
            case.check(c["valid"], f"{c['name']}: a valid launch")
            case.equal(hashlib.sha256(jcs(asked).encode()).hexdigest(), c["digest"], f"{c['name']}: digest")
        case.check(any("group_id" in c["message"]["data"] for c in launches), "a launch naming a group")
        case.check(any("group_id" not in c["message"]["data"] for c in launches), "a launch naming none")
        case.equal(len({c["digest"] for c in launches}), len(launches), "every digest another")


def check_session_groups(file, data, report):
    """host-work/requests-v1's `session_groups` (designs/groups.md §4):
    each case's matches, group and launch verdict derived from the
    groups and the documents, whose digests are computed here."""
    with report.case(file, "session groups") as case:
        section = data["session_groups"]
        documents = {}
        for text in section["documents"]:
            document = json.loads(text, object_pairs_hook=_no_duplicates)
            case.equal(sorted(document), ["group_id", "repos", "salt", "v"], "a document's fields")
            labels = document["repos"]
            case.equal(labels, sorted(labels), "its repos sorted")
            case.equal(len({ascii_lower(label) for label in labels}), len(labels), "each repo once")
            documents[hashlib.sha256(text.encode()).hexdigest()] = document

        def repos_of(group):
            document = documents.get(group.get("repos_hash"))
            return [ascii_lower(label) for label in document["repos"]] if document and document["group_id"] == group["id"] else []

        seen = set()
        for c in section["cases"]:
            matches = [p["id"] for p in section["groups"] if c["host_id"] in p["hosts"] and c["repo_key"] in repos_of(p)]
            named = c["named"]
            if len(matches) == 1:
                group = matches[0]
            else:
                group = named if named in matches else None
            if named is not None and named not in matches:
                launch = {"code": "forbidden", "detail": NOT_IN_THAT_GROUP}
            elif named is None and len(matches) > 1:
                launch = {"code": "forbidden", "detail": NAME_A_GROUP}
            else:
                launch = {"group_id": group}
            case.equal(c["matches"], matches, f"{c['name']}: matches")
            case.equal(c["group_id"], group, f"{c['name']}: the session's group")
            case.equal(c["launch"], launch, f"{c['name']}: a launch")
            seen.add(launch.get("detail", "refused by none"))
        case.equal(seen, {NAME_A_GROUP, NOT_IN_THAT_GROUP, "refused by none"}, "both refusals and a launch")
        case.check(any(p.get("repos_hash") and p["repos_hash"] not in documents for p in section["groups"]), "a document not held")
        case.check(any("repos_hash" not in p for p in section["groups"]), "a group without repos")


# ------------------------------------------------------ host-work/items-v1

# Items of v0.20.0 (designs/messages-and-tasks.md), read here from the
# document: §5's statuses, §6's reasons, §7's receipt, §3's address, §4.2's
# target and status shape, §9's decisions, §12's activity list. Each reader
# below gives why it refuses a value (the member or rule), or None.

# §5, in its order: (status, a receipt may carry it, a message can have it,
# a task can have it).
ITEM_STATUSES = (
    ("sent", False, True, True),
    ("relayed", False, True, True),
    ("delivered", True, True, True),
    ("consumed", True, True, True),
    ("working", True, False, True),
    ("paused", True, False, True),
    ("completed", True, False, True),
    ("cancelled", True, True, True),
)
ITEM_STATUS = {s[0]: {"receipt": s[1], "message": s[2], "task": s[3]} for s in ITEM_STATUSES}
# §6's table: the texts with no varying part, by the status they stand
# beside. A reason's name in code is its text with `_` for each space.
ITEM_REASONS = {
    "delivered": (
        "no agent running", "agent not ready", "agent working", "host not ready",
        "waiting for attachments", "sender on hold",
    ),
    "paused": (
        "waiting for approval", "waiting for an answer",
        "interrupted", "failed", "needs a decision", "answer not read",
    ),
    "cancelled": (
        "by sender", "by owner", "expired", "no decision",
        "sender left the group", "messaging off", "sender removed", "not accepted",
    ),
}
# A Paused task's reasons while its turn is alive; with the others it is over.
ITEM_TURN_ALIVE = ("waiting for approval", "waiting for an answer")
ITEM_KINDS = ("message", "task")
# §4.2 "Features": the feature a host lists to serve each request. A cancel,
# a task's query and a message's query need none beyond the one hosting lists
# for them already.
ITEM_FEATURES = {
    "work_resume": "host.work", "work_done": "host.work", "activity_list": "host.activity",
    "work_cancel": "host.work", "work_query": "host.work",
    "message_publish": "host.messages", "message_query": "host.messages",
    "work_interrupt": "host.work",
}
# A `work_interrupt` with `rollback` goes only to a host listing this too
# (host-work-v1 §11.2).
ITEM_ROLLBACK_FEATURE = "host.interrupt_rollback"
MAX_ITEM_SESSIONS = 32  # the agents one message reaches (messages-and-tasks.md §3)
MAX_ACTIVITY_ENTRIES = 64
MAX_ITEM_ADDRESS_BYTES = 32 + 1 + 128 + 1 + 256 + 1 + 16


def item_finished(kind, status):
    """§5: an item is finished when it is Completed or Cancelled, or, for a
    message, Consumed. A status alone doesn't say."""
    return status in ("completed", "cancelled") or (kind == "message" and status == "consumed")


def _session_id(v):
    return isinstance(v, str) and re.fullmatch(SESSION_ID, v) is not None


def _opaque_id(v):
    return isinstance(v, str) and re.fullmatch(OPAQUE_ID, v) is not None


def _host_id(v):
    """The host id rule (designs/atem-identity.md): 1 to 128 of
    [A-Za-z0-9-]."""
    return isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9-]{1,128}", v) is not None


def item_reason_known(text):
    """The table's reason `text` is, with the status it stands beside:
    (status, {name, its varying parts}), or None. `<host> is offline`: an
    id of the host id rule. `taken by <k> of <n> agents`: decimals of
    one or two digits with no leading zero, k < n <= 32. `several agents
    match: <ids>`: two or more session ids joined by ", ", ascending."""
    for status, texts in ITEM_REASONS.items():
        if text in texts:
            reason = {"name": text.replace(" ", "_")}
            if status == "paused":
                reason["turn_over"] = text not in ITEM_TURN_ALIVE
            return status, reason
    if text.endswith(" is offline"):
        host = text[: -len(" is offline")]
        return ("relayed", {"name": "host_offline", "host": host}) if _host_id(host) else None
    if text.startswith("taken by ") and text[len("taken by "):].endswith(" agents"):
        counts = text[len("taken by "): -len(" agents")].split(" of ", 1)
        if len(counts) != 2 or not all(re.fullmatch(r"0|[1-9][0-9]?", c) for c in counts):
            return None
        k, n = int(counts[0]), int(counts[1])
        return ("delivered", {"name": "taken_by", "k": k, "n": n}) if k < n <= MAX_ITEM_SESSIONS else None
    if text.startswith("several agents match: "):
        sessions = text[len("several agents match: "):].split(", ")
        ok = len(sessions) >= 2 and all(_session_id(s) for s in sessions) and all(a < b for a, b in zip(sessions, sessions[1:]))
        return ("cancelled", {"name": "several_agents_match", "sessions": sessions}) if ok else None
    return None


def item_reason(status, text):
    """`text` as a reason beside `status` (§6): None when it is no reason
    beside any status (empty, over 256 bytes, a control or format
    character: the task hint detail's rules); the table's reason when it
    is one beside that status; else an unknown reason, which keeps its
    text and refuses nothing."""
    if not isinstance(text, str) or text == "" or len(text.encode()) > 256 or any(is_control(c) or is_format(c) for c in text):
        return None
    known = item_reason_known(text)
    return known[1] if known is not None and known[0] == status else {"name": "unknown"}


def several_agents_match_text(matched):
    """The reason for the agents `matched`: their ids ascending, each once,
    as many as fit in 256 bytes; None for fewer than two."""
    sessions = sorted(set(matched))
    if len(sessions) < 2 or not all(_session_id(s) for s in sessions):
        return None
    head = "several agents match: "
    return head + ", ".join(sessions[: (256 - len(head) + 2) // (16 + 2)])


def _item_members(value, required, optional=()):
    """A JSON object with every member of `required`, any of `optional`,
    nothing else and no null."""
    if not isinstance(value, dict):
        return "not an object"
    if not all(k in value for k in required) or any(k not in required and k not in optional for k in value) or any(v is None for v in value.values()):
        return "members"
    return None


def item_state_read(o):
    """`status`, `reason` and `n` as written: (status, reason or None, n),
    or why not."""
    status = o["status"]
    if not isinstance(status, str) or status not in ITEM_STATUS:
        return "status"
    reason = None
    if "reason" in o:
        reason = item_reason(status, o["reason"])
        if reason is None:
            return "reason"
    if not safe_int(o["n"]):
        return "n"
    return status, reason, o["n"]


def item_state_why(kind, status, reason, n, receipt):
    """What holds of a status, its reason and its counter wherever they
    stand: the status one the item's kind has; Paused and Cancelled always
    with a reason. One rule for `n`: Sent and Relayed only with 0, and 0
    only with Sent, Relayed or Cancelled: a sending host's own statuses,
    held before the target's first receipt (a Cancelled it recorded
    itself). An item's status in an answer and an activity entry carry
    them; a receipt (`receipt`) never does: its status is one a receipt
    carries and its `n` counts from 1."""
    if (kind is not None and not ITEM_STATUS[status][kind]) or (receipt and not ITEM_STATUS[status]["receipt"]):
        return "status"
    if reason is None and status in ("paused", "cancelled"):
        return "reason"
    if status in ("sent", "relayed"):
        n_ok = n == 0
    else:
        n_ok = n >= 1 or (not receipt and status == "cancelled")
    return None if n_ok else "n"


def _snapshots_shaped(value):
    """Context snapshots as they are written: a list of objects with
    exactly a snapshot's members, each of its type."""
    return isinstance(value, list) and all(
        isinstance(s, dict) and sorted(s) == ["digest", "id", "kind", "text", "version"]
        and s["kind"] in ("memory", "vault", "result")
        and all(isinstance(s[k], str) for k in ("digest", "id", "text"))
        and type(s["version"]) is int and 0 <= s["version"] < 2**64
        for s in value
    )


def content_ok(text, context):
    """A message's text and context (§1): at most 16 KiB with no control
    character but a line feed or a tab, 0 to 8 memory or vault snapshots
    with such a text, text that isn't blank or at least one snapshot, and a
    framed prompt within 32,768 bytes (§13)."""
    return (
        len(text.encode()) <= 16 * 1024
        and (any(c not in WHITE_SPACE for c in text) or len(context) >= 1)
        and _clean(text)
        and len(context) <= 8
        and all(task_snapshot_ok(s) and _clean(s["text"]) for s in context)
        and framed_ok(text, context)
    )


def item_why(value):
    """An `item` object (§4.2): exactly `id`, `kind`, `status`, `n`, `at`
    and an optional `reason`; a message to astation that a member device
    reads (§4.3) also `text` and `context` together, with an optional
    `from_session`: a text of at most 16 KiB with no control character but
    a line feed or a tab, 0 to 8 memory or vault snapshots, a session id;
    text that isn't blank, or at least one snapshot (§1)."""
    why = _item_members(value, ["id", "kind", "status", "n", "at"], ["reason", "text", "context", "from_session"])
    if why:
        return why
    state = item_state_read(value)
    if isinstance(state, str):
        return state
    status, reason, n = state
    content = "text" in value and "context" in value
    if content:
        if not isinstance(value["text"], str):
            return "text"
        if not _snapshots_shaped(value["context"]):
            return "context"
        if "from_session" in value and not isinstance(value["from_session"], str):
            return "from_session"
    elif any(k in value for k in ("text", "context", "from_session")):
        return "content"
    if not isinstance(value["id"], str):
        return "id"
    if value["kind"] not in ITEM_KINDS:
        return "kind"
    if not safe_int(value["at"]):
        return "at"
    if not is_uuid(value["id"], 4):
        return "id"
    why = item_state_why(value["kind"], status, reason, n, False)
    if why:
        return why
    if content and not (
        value["kind"] == "message"
        and content_ok(value["text"], value["context"])
        and ("from_session" not in value or _session_id(value["from_session"]))
    ):
        return "content"
    return None


def _safe_integer(text):
    n = int(text)
    if abs(n) > 2**53 - 1:
        raise NotStrict(f"integer out of range: {text}")
    return n


def receipt_why(plain):
    """A receipt's sealed plaintext (§7): strict JSON within a host
    plaintext's bound, exactly `kind: "receipt"`, `id`, `status`, `at`, `n`
    and an optional `reason` and `answer`, canonical. The status is one a
    receipt carries and `n` counts from 1. `answer`, the reply object of
    host-work-v1 §4 "Reply" with each of its members, comes only with
    `completed`, in state `submitted` and not dropped, its `result_id` the
    task's."""
    if len(plain.encode()) > MAX_PLAINTEXT_BYTES:
        return "not strict JSON"
    try:
        value = json.loads(plain, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant, parse_int=_safe_integer)
    except ValueError:
        return "not strict JSON"
    why = _item_members(value, ["kind", "id", "status", "at", "n"], ["reason", "answer"])
    if why:
        return why
    if value["kind"] != "receipt":
        return "kind"
    state = item_state_read(value)
    if isinstance(state, str):
        return state
    status, reason, n = state
    answer = value.get("answer")
    reply_keys = ["context", "digest", "dropped", "result_id", "state", "submitted_at", "text"]
    if "answer" in value and not (isinstance(answer, dict) and sorted(answer) == reply_keys and _snapshots_shaped(answer["context"])):
        return "answer"
    if not isinstance(value["id"], str):
        return "id"
    if not safe_int(value["at"]):
        return "at"
    if not is_uuid(value["id"], 4):
        return "id"
    why = item_state_why(None, status, reason, n, True)
    if why:
        return why
    if "answer" in value and not (
        status == "completed"
        and channel_reply_ok(answer)
        and answer["state"] == "submitted"
        and not answer["dropped"]
        and answer["result_id"] == result_id_of(value["id"])
    ):
        return "answer"
    if jcs(value) != plain:
        return "not canonical"
    return None


def _repo_part(v):
    """An address's repo part, also a target's `repo`: 1 to 256 bytes, no
    empty part between its `/`, and no control or format character and no
    white space, as a repo key holds none."""
    return (
        isinstance(v, str) and 1 <= len(v.encode()) <= 256 and all(v.split("/"))
        and not any(is_control(c) or is_format(c) or c in WHITE_SPACE for c in v)
    )


def item_address(text):
    """An address by §3's splitting rule: (why, None), or (None, parts):
    `{"astation": True}` for the word in any case, else the group (1 to
    32 of [A-Za-z0-9-], never that word), then the host (the device list's
    id rule), then the repo (the parts left, joined again) and the session
    (the last part when it is a session id)."""
    if len(text.encode()) > MAX_ITEM_ADDRESS_BYTES:
        return "too long", None
    if text.isascii() and text.lower() == "astation":
        return None, {"astation": True}
    group, *rest = text.split("/")
    if re.fullmatch(r"[A-Za-z0-9-]{1,32}", group) is None or group.lower() == "astation":
        return "group", None
    parts = {"group": group}
    if rest:
        host, *rest = rest
        if not _opaque_id(host):
            return "host", None
        parts["host"] = host
    session = rest.pop() if rest and _session_id(rest[-1]) else None
    if rest:
        if not _repo_part("/".join(rest)):
            return "repo", None
        parts["repo"] = "/".join(rest)
    if session is not None:
        parts["session"] = session
    return None, parts


def item_target_why(value):
    """A channel request's `target` (§4.2): the host triple with exactly
    `session_id` and `process_gen` (one session named directly), or with
    `group_id` and an optional `repo` and `session`."""
    triple = ["account_id", "atem_device_id", "host_trust_gen"]
    direct = isinstance(value, dict) and "session_id" in value
    names = ["session_id", "process_gen"] if direct else ["group_id", "repo", "session"]
    why = _item_members(value, triple + names[: 2 if direct else 1], names[2 if direct else 1:])
    if why:
        return why
    for key in triple[:2]:
        if not isinstance(value[key], str):
            return key
    if not safe_int(value["host_trust_gen"]):
        return "host_trust_gen"
    for key in names:
        if key in value and not isinstance(value[key], str):
            return key
    if not host_target_ok({k: value[k] for k in triple}):
        return "host"
    rules = {
        "session_id": _session_id, "process_gen": lambda v: is_uuid(v, 4),
        "group_id": lambda v: is_uuid(v, 4), "repo": _repo_part, "session": _session_id,
    }
    for key in names:
        if key in value and not rules[key](value[key]):
            return key
    return None


def item_message_ok(m, host):
    """`message_publish`'s `message` (§4.2): exactly its eight members, UUID
    v4 `message_id` and `workflow_id`, a member's or a service's principal
    as `sender`, its times (the expiry after the creation, at most 24 hours
    later), a target on the request's host, and a message's content."""
    if _item_members(m, ["message_id", "workflow_id", "sender", "created_at", "expires_at", "target", "text", "context"]):
        return False
    return (
        is_uuid(m["message_id"], 4)
        and is_uuid(m["workflow_id"], 4)
        and isinstance(m["sender"], str)
        and m["sender"].partition(":")[0] in ("member", "service")
        and _opaque_id(m["sender"].partition(":")[2])
        and safe_int(m["created_at"])
        and safe_int(m["expires_at"])
        and 0 < m["expires_at"] - m["created_at"] <= 24 * 60 * 60 * 1000
        and item_target_why(m["target"]) is None
        and all(m["target"][k] == host[k] for k in ("account_id", "atem_device_id", "host_trust_gen"))
        and isinstance(m["text"], str)
        and _snapshots_shaped(m["context"])
        and content_ok(m["text"], m["context"])
    )


def item_request_why(message):
    """A whole `work_resume`, `work_done`, `activity_list`,
    `message_publish`, `work_cancel`, `work_query`, `message_query` or
    `work_interrupt` request (§4.2, §9, §12),
    `{"type":"session","data":{...}}`: why its `data` is refused, or
    None. Within a request's bound, one of the eight ops, the op's exact
    members (never null), v 1, a UUID v4 id, the host triple; a decision
    names its task and its `request_id` (UUID v4s), a list optionally one
    group and its cursor `after`; a cancel, a query and an interrupt name
    their item by a UUID v4 (`message_id` for a message's query, `task_id`
    for the others, a cancel's the id of a task or of a message); an
    interrupt's optional `rollback` is exactly `{task_id}`, a UUID v4 other
    than the interrupted task's."""
    if not (isinstance(message, dict) and sorted(message) == ["data", "type"] and message["type"] == "session"):
        return "not a session message"
    d = message["data"]
    if len(json.dumps(d, separators=(",", ":"), ensure_ascii=False).encode()) > MAX_REQUEST_BYTES:
        return "too large"
    op = d.get("op") if isinstance(d, dict) else None
    if op in ("work_resume", "work_done"):
        why = _item_members(d, ["v", "op", "id", "host", "task_id", "request_id"])
    elif op == "activity_list":
        why = _item_members(d, ["v", "op", "id", "host", "after"], ["group_id"])
    elif op in ("work_cancel", "work_query"):
        why = _item_members(d, ["v", "op", "id", "host", "task_id"])
    elif op == "message_publish":
        why = _item_members(d, ["v", "op", "id", "host", "message"])
    elif op == "message_query":
        why = _item_members(d, ["v", "op", "id", "host", "message_id"])
    elif op == "work_interrupt":
        why = _item_members(d, ["v", "op", "id", "host", "task_id"], ["rollback"])
    else:
        return "op" if isinstance(d, dict) else "not an object"
    if why:
        return why
    if type(d["v"]) is not int or d["v"] != 1:
        return "v"
    if not is_uuid(d["id"], 4):
        return "id"
    if not host_target_ok(d["host"]):
        return "host"
    if op == "activity_list":
        if "group_id" in d and not is_uuid(d["group_id"], 4):
            return "group_id"
        return None if safe_int(d["after"]) else "after"
    if op == "message_publish":
        return None if item_message_ok(d["message"], d["host"]) else "message"
    if op == "message_query":
        return None if is_uuid(d["message_id"], 4) else "message_id"
    if not is_uuid(d["task_id"], 4):
        return "task_id"
    if op in ("work_resume", "work_done"):
        return None if is_uuid(d["request_id"], 4) else "request_id"
    if "rollback" in d:
        r = d["rollback"]
        if not (isinstance(r, dict) and sorted(r) == ["task_id"] and is_uuid(r["task_id"], 4) and r["task_id"] != d["task_id"]):
            return "rollback"
    return None


def item_request_available(message, features):
    """Whether a host whose welcome lists `features` is sent the request
    (read): its feature, and for a `work_interrupt` with `rollback`
    `host.interrupt_rollback` too."""
    d = message["data"]
    return ITEM_FEATURES[d["op"]] in features and ("rollback" not in d or ITEM_ROLLBACK_FEATURE in features)


def activity_entry_why(value):
    """An activity entry (§12): exactly `seq` (from 1), `id`, `kind`,
    `from` (`{sender, session?}`: a principal, a session id), `to`
    (`{astation: true}`, a message only, or `{host_id, sessions?}`: the
    agents reached, each once, at most 32 for a message and one for a task,
    left out while none was), `status`, `n`, `created_at`, `changed_at` and
    an optional `group_id`, `reason` and `schedule_id` (the schedule a run
    was made by, a UUID v4, §16: a member device's task only); no text,
    context or answer. A `host:` sender follows the host id rule. Any of the
    eight statuses: `n` 0 with Sent and Relayed, and with a Cancelled the
    host recorded itself."""
    why = _item_members(value, ["seq", "id", "kind", "from", "to", "status", "n", "created_at", "changed_at"], ["group_id", "reason", "schedule_id"])
    if why:
        return why
    sender, to = value["from"], value["to"]
    if _item_members(sender, ["sender"], ["session"]) or not all(isinstance(v, str) for v in sender.values()):
        return "from"
    astation = isinstance(to, dict) and "astation" in to
    if astation:
        if _item_members(to, ["astation"]) or to["astation"] is not True:
            return "to"
    else:
        sessions = to.get("sessions") if isinstance(to, dict) else None
        if _item_members(to, ["host_id"], ["sessions"]) or not isinstance(to["host_id"], str):
            return "to"
        if "sessions" in to and not (isinstance(sessions, list) and 1 <= len(sessions) <= MAX_ITEM_SESSIONS and all(isinstance(s, str) for s in sessions)):
            return "to"
    state = item_state_read(value)
    if isinstance(state, str):
        return state
    status, reason, n = state
    if not safe_int(value["seq"]):
        return "seq"
    if not isinstance(value["id"], str):
        return "id"
    if value["kind"] not in ITEM_KINDS:
        return "kind"
    if "group_id" in value and not isinstance(value["group_id"], str):
        return "group_id"
    for key in ("created_at", "changed_at"):
        if not safe_int(value[key]):
            return key
    if value["seq"] == 0:
        return "seq"
    if not is_uuid(value["id"], 4):
        return "id"
    if "group_id" in value and not is_uuid(value["group_id"], 4):
        return "group_id"
    form, _, name = sender["sender"].partition(":")
    sender_ok = _host_id(name) if form == "host" else form in ("member", "service", "browser") and _opaque_id(name)
    if not sender_ok or ("session" in sender and not _session_id(sender["session"])):
        return "from"
    if astation:
        to_ok = value["kind"] == "message"
    else:
        reached = to.get("sessions", [])
        to_ok = (
            _opaque_id(to["host_id"])
            and len(reached) <= (MAX_ITEM_SESSIONS if value["kind"] == "message" else 1)
            and all(_session_id(s) for s in reached)
            and len(set(reached)) == len(reached)
        )
    if not to_ok:
        return "to"
    why = item_state_why(value["kind"], status, reason, n, False)
    if why:
        return why
    if "schedule_id" in value and not (is_uuid(value["schedule_id"], 4) and value["kind"] == "task" and form == "member"):
        return "schedule_id"
    return None


def item_result_why(value):
    """A result's body: `{kind: "item", item}`, or one page of the activity
    list, `{kind: "activity", entries, next, more}`: at most 64 entries in
    ascending `seq`, `next` (the cursor to ask with next) never behind the
    last of them."""
    kind = value.get("kind") if isinstance(value, dict) else None
    if kind == "item":
        return _item_members(value, ["kind", "item"]) or item_why(value["item"])
    if kind != "activity":
        return "kind"
    why = _item_members(value, ["kind", "entries", "next", "more"])
    if why:
        return why
    entries = value["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_ACTIVITY_ENTRIES:
        return "entries"
    for entry in entries:
        why = activity_entry_why(entry)
        if why:
            return why
    if not safe_int(value["next"]):
        return "next"
    if type(value["more"]) is not bool:
        return "more"
    if not all(a["seq"] < b["seq"] for a, b in zip(entries, entries[1:])):
        return "entries"
    if entries and value["next"] < entries[-1]["seq"]:
        return "next"
    return None


def item_response_why(data, body_why=item_result_why):
    """A `host_work_result` (its data) answering one of the eight requests:
    exactly `v` 1, `op`, `id`, `re`, `host`, `attachment_gen`, `channel_id`
    and `result`, whose body `body_why` reads."""
    bad = "invalid host work result"
    h = data.get("host") if isinstance(data, dict) else None
    if (
        _item_members(data, ["v", "op", "id", "re", "host", "attachment_gen", "channel_id", "result"])
        or not (isinstance(h, dict) and sorted(h) == ["account_id", "atem_device_id", "host_trust_gen"])
        or not (isinstance(h["account_id"], str) and isinstance(h["atem_device_id"], str) and type(h["host_trust_gen"]) is int and h["host_trust_gen"] >= 0)
        or not all(isinstance(data[k], str) for k in ("id", "re", "attachment_gen", "channel_id"))
    ):
        return bad
    why = body_why(data["result"])
    if why:
        return why
    if not (
        type(data["v"]) is int and data["v"] == 1 and data["op"] == "host_work_result"
        and all(is_uuid(data[k], 4) for k in ("id", "re", "attachment_gen"))
        and host_target_ok(h) and data["channel_id"] != ""
    ):
        return bad
    return None


def item_result_answers(request, result):
    """Whether a result (its data, read) answers a request (the whole
    message, read): its `re` and host triple; then the status of the item
    the request names: a task's for a decision, a `work_query` and a
    `work_interrupt` (never its rollback task's), a task's or a message's
    for a `work_cancel`, a message's for a `message_publish` and a
    `message_query`, which alone may come with the message's content (§4.3); or a page that follows the
    cursor asked with: every entry after it, `next` never behind it and
    ahead of it when `more`, and with a group asked for only that
    group's entries."""
    d, body = request["data"], result["result"]
    if result["re"] != d["id"] or result["host"] != d["host"]:
        return False
    if body["kind"] == "item":
        item, op = body["item"], d["op"]
        if op == "message_query":
            return item["id"] == d["message_id"] and item["kind"] == "message"
        if op == "message_publish":
            return item["id"] == d["message"]["message_id"] and item["kind"] == "message" and "text" not in item
        if op == "work_cancel":
            return item["id"] == d["task_id"] and "text" not in item
        return op in ("work_resume", "work_done", "work_query", "work_interrupt") and item["id"] == d["task_id"] and item["kind"] == "task"
    if d["op"] != "activity_list":
        return False
    entries, after = body["entries"], d["after"]
    return (
        (not entries or entries[0]["seq"] > after)
        and body["next"] >= after
        and (not body["more"] or body["next"] > after)
        and ("group_id" not in d or all(e.get("group_id") == d["group_id"] for e in entries))
    )


def activity_changed_why(message):
    """The unsolicited `activity_changed` (§12), a whole `session` message:
    exactly `v` 1, `op`, a UUID v4 `id` and one `entry`."""
    bad = "invalid activity_changed"
    if not (isinstance(message, dict) and sorted(message) == ["data", "type"] and message["type"] == "session"):
        return bad
    data = message["data"]
    if _item_members(data, ["v", "op", "id", "entry"]):
        return bad
    if not (type(data["v"]) is int and data["v"] == 1 and data["op"] == "activity_changed" and is_uuid(data["id"], 4)):
        return bad
    return activity_entry_why(data["entry"])


def check_items(file, data, report):
    """host-work/items-v1 (designs/messages-and-tasks.md): the statuses'
    table, every reason read beside its status (the table's, the unknown
    ones, the refused ones), the `several agents match` text, and every
    item, receipt, address, target, request, gate, activity entry, result,
    correlation and `activity_changed`: each verdict, and each refused
    case's `why`, recomputed here from the rules above."""
    with report.case(file, "file") as case:
        case.equal(data.get("name"), "items-v1", "name")
        sections = (
            "statuses", "reasons", "reasons_unknown", "reasons_refused", "several_agents_match",
            "items", "items_refused", "receipts", "receipts_refused", "addresses", "addresses_refused",
            "targets", "targets_refused", "requests", "requests_refused", "gates", "entries", "entries_refused",
            "results", "results_refused", "answers", "activity_changed", "activity_changed_refused",
        )
        case.equal(sorted(data), sorted(sections + ("name", "note")), "exactly its sections")

    with report.case(file, "statuses") as case:
        want = [
            {
                "status": s[0], "finished_message": item_finished("message", s[0]), "finished_task": item_finished("task", s[0]),
                "receipt": s[1], "message": s[2], "task": s[3],
            }
            for s in ITEM_STATUSES
        ]
        case.equal(data["statuses"], want, "the eight statuses in §5's order, with what holds of each")

    with report.case(file, "reasons") as case:
        for c in data["reasons"]:
            case.equal(item_reason(c["status"], c["text"]), c["reason"], f"{c['text'][:48]!r} beside {c['status']}")
            for other in ITEM_STATUS:
                if other != c["status"]:
                    case.equal(item_reason(other, c["text"]), {"name": "unknown"}, f"{c['text'][:48]!r} beside {other}: unknown")
        held = {(c["status"], c["text"]) for c in data["reasons"]}
        table = {(status, text) for status, texts in ITEM_REASONS.items() for text in texts}
        case.check(table <= held, "every reason of §6's table without a varying part", f"missing {sorted(table - held)}")
        names = {c["reason"]["name"] for c in data["reasons"]}
        case.check({"host_offline", "taken_by", "several_agents_match"} <= names, "each reason with a varying part")
    with report.case(file, "reasons_unknown") as case:
        for c in data["reasons_unknown"]:
            case.equal(item_reason(c["status"], c["text"]), {"name": "unknown"}, f"{c['text'][:48]!r} beside {c['status']}")
        case.check(
            any(item_reason_known(c["text"]) is not None for c in data["reasons_unknown"]),
            "another status's reason among them",
        )
    with report.case(file, "reasons_refused") as case:
        for c in data["reasons_refused"]:
            for status in ITEM_STATUS:
                case.check(item_reason(status, c["text"]) is None, f"{c['name']} beside {status}: no reason")
    with report.case(file, "several_agents_match") as case:
        c = data["several_agents_match"]
        case.equal(several_agents_match_text(c["matched"]), c["text"], "the ids ascending, each once, as many as fit")
        case.check(len(set(c["matched"])) < len(c["matched"]) and len(c["text"].encode()) <= 256, "an agent matched twice; a text within 256 bytes")
        case.check(len(c["text"].split(", ")) < len(set(c["matched"])), "more agents than fit")
        case.equal(item_reason_known(c["text"]), ("cancelled", {"name": "several_agents_match", "sessions": c["text"].split(": ")[1].split(", ")}), "the text reads back")

    def group(name, why_of, value_of):
        """A section and its refused twin: each case reads, or is refused
        with exactly its `why`."""
        with report.case(file, name) as case:
            for c in data[name]:
                case.equal(why_of(value_of(c)), None, f"{c.get('name', c.get('text'))}: read")
        with report.case(file, f"{name}_refused") as case:
            for c in data[f"{name}_refused"]:
                case.equal(why_of(value_of(c)), c["why"], f"{c.get('name', c.get('text'))!r}")

    group("items", item_result_why, lambda c: c["result"])
    with report.case(file, "items: coverage") as case:
        read = [c["result"]["item"] for c in data["items"]]
        for kind in ITEM_KINDS:
            want = {s for s in ITEM_STATUS if ITEM_STATUS[s][kind]}
            case.equal({i["status"] for i in read if i["kind"] == kind}, want, f"a {kind} in each status it can have")
            # A sending host's own status, before the target's first receipt.
            case.equal({i["status"] for i in read if i["kind"] == kind and i["n"] == 0}, {"sent", "relayed", "cancelled"}, f"a {kind} with n 0: sent, relayed and cancelled")
        case.check(any(i["status"] == "cancelled" and i["n"] >= 1 for i in read), "a cancelled from a receipt, n from 1")
        refused = [c["result"]["item"] for c in data["items_refused"] if c["why"] == "n" and isinstance(c["result"].get("item"), dict)]
        case.check({i.get("status") for i in refused if i.get("n") == 0} >= {"delivered", "consumed", "working", "paused", "completed"}, "n 0 refused beside every other status")
        case.check({i.get("status") for i in refused if type(i.get("n")) is int and i["n"] >= 1} >= {"sent", "relayed"}, "sent and relayed refused with n from 1")
        case.check(any("text" in i and "from_session" in i for i in read) and any("text" in i and "from_session" not in i for i in read), "a message to astation read, from a session and from the owner's terminal")
    group("receipts", receipt_why, lambda c: c["plain"])
    with report.case(file, "receipts: coverage") as case:
        read = [json.loads(c["plain"]) for c in data["receipts"]]
        case.equal({r["status"] for r in read}, {s for s in ITEM_STATUS if ITEM_STATUS[s]["receipt"]}, "each status a receipt carries")
        refused = [json.loads(c["plain"]) for c in data["receipts_refused"] if c["why"] in ("status", "n") and c["plain"].startswith("{")]
        case.check({(r["status"], c) for r in refused for c in [r["n"]]} >= {("sent", 0), ("relayed", 0), ("cancelled", 0)}, "a sending host's own statuses refused in a receipt")
        case.check(any("answer" in r for r in read) and any(r["status"] == "completed" and "answer" not in r for r in read), "completed with its answer, and with none")
    group("addresses", lambda text: item_address(text)[0], lambda c: c["text"])
    with report.case(file, "addresses: parts") as case:
        for c in data["addresses"]:
            parts = {k: v for k, v in c.items() if k != "text"}
            case.equal(item_address(c["text"])[1], parts, f"{c['text'][:48]!r}: its parts")
            back = "astation" if parts.get("astation") else "/".join(parts[k] for k in ("group", "host", "repo", "session") if k in parts)
            case.equal(back, c["text"], f"{c['text'][:48]!r}: formats back")
    group("targets", item_target_why, lambda c: c["target"])
    with report.case(file, "requests") as case:
        for c in data["requests"]:
            case.equal(item_request_why(c["message"]), None, f"{c['name']}: read")
            case.equal(ITEM_FEATURES[c["message"]["data"]["op"]], c["feature"], f"{c['name']}: its feature")
        case.equal({c["message"]["data"]["op"] for c in data["requests"]}, set(ITEM_FEATURES), "each of the eight requests")
        asked = {(c["message"]["data"]["task_id"], "rollback" in c["message"]["data"]) for c in data["requests"] if c["message"]["data"]["op"] == "work_interrupt"}
        case.equal({rollback for _, rollback in asked}, {True, False}, "an interrupt with a rollback, and one without")
        cancelled = {c["message"]["data"]["task_id"] for c in data["requests"] if c["message"]["data"]["op"] == "work_cancel"}
        case.check(len(cancelled) >= 2, "a cancel of a task, and one of a message")
    with report.case(file, "requests_refused") as case:
        for c in data["requests_refused"]:
            case.equal(item_request_why(c["message"]), c["why"], f"{c['name']!r}")
    with report.case(file, "gates") as case:
        for g in data["gates"]:
            # `rollback: true` only: a `work_interrupt` that carries a
            # `rollback`.
            rollback = "rollback" in g
            fields = ["available", "features", "request"] + (["rollback"] if rollback else [])
            case.check(sorted(g) == fields, f"{g.get('request')}: exactly its fields")
            case.check(not rollback or (g["rollback"] is True and g["request"] == "work_interrupt"), f"{g.get('request')}: a rollback only with an interrupt")
            asked = [
                c["message"] for c in data["requests"]
                if c["message"]["data"]["op"] == g["request"] and ("rollback" in c["message"]["data"]) == rollback
            ]
            case.check(len(asked) >= 1, f"{g['request']}: a request of the file", f"rollback {rollback}")
            for message in asked:
                case.equal(item_request_available(message, g["features"]), g["available"], f"{g['request']} with {g['features']}")
        for op in ITEM_FEATURES:
            case.equal({g["available"] for g in data["gates"] if g["request"] == op}, {True, False}, f"{op}: both verdicts")
        with_rollback = [g for g in data["gates"] if "rollback" in g]
        case.equal({g["available"] for g in with_rollback}, {True, False}, "an interrupt with a rollback: both verdicts")
        case.check(
            any(not g["available"] and ITEM_FEATURES["work_interrupt"] in g["features"] for g in with_rollback),
            "a rollback refused for want of host.interrupt_rollback alone",
        )
    group("entries", activity_entry_why, lambda c: c["entry"])
    with report.case(file, "entries: coverage") as case:
        read = [c["entry"] for c in data["entries"]]
        case.check(all(not ({"text", "context", "answer"} & set(e)) for e in read), "no text, context or answer")
        case.check(
            all((e["n"] == 0) == (e["status"] in ("sent", "relayed")) for e in read if e["status"] != "cancelled"),
            "n 0 exactly with sent and relayed, a cancelled aside",
        )
        case.check({"sent", "relayed"} <= {e["status"] for e in read}, "a sender's own sent and relayed")
        case.equal({e["n"] == 0 for e in read if e["status"] == "cancelled"}, {True, False}, "a cancelled the host recorded itself (n 0), and one a receipt told")
        case.check(any("astation" in e["to"] for e in read) and any("sessions" not in e["to"] and "astation" not in e["to"] for e in read), "one to the people in Astation; one that reached no agent yet")
        case.equal({e["from"]["sender"].split(":")[0] for e in read}, {"host", "member", "service", "browser"}, "each form of sender")
        case.check(any("schedule_id" in e for e in read), "a run of a schedule")
    group("results", item_response_why, lambda c: c["result"])
    with report.case(file, "answers") as case:
        for c in data["answers"]:
            case.check(item_request_why(c["request"]) is None and item_response_why(c["result"]) is None, f"{c['name']}: a request and a result that read")
            case.equal(item_result_answers(c["request"], c["result"]), c["answers"], f"{c['name']}: answers")
        case.equal({c["answers"] for c in data["answers"]}, {True, False}, "both verdicts")
        for op in ITEM_FEATURES:
            case.equal({c["answers"] for c in data["answers"] if c["request"]["data"]["op"] == op}, {True, False}, f"{op}: both verdicts")
        case.check(
            any(c["answers"] and c["request"]["data"]["op"] == "message_query" and "text" in c["result"]["result"]["item"] for c in data["answers"]),
            "a message's query answered with the message's content",
        )
        case.check(
            any(c["answers"] and c["request"]["data"]["op"] == "work_cancel" and c["result"]["result"]["item"]["kind"] == "message" for c in data["answers"]),
            "a cancel answered with a message's status",
        )
    group("activity_changed", activity_changed_why, lambda c: c["message"])


# -------------------------------------------------- host-work/schedules-v1

# Schedules (messages-and-tasks.md §16), read here from the document: §16.5's
# requests, §16.6's schedule and its runs, §16.7's limits. Each reader below
# gives why it refuses a value (the member or rule), or None.

SCHEDULES_FEATURE = "host.schedules"
MINUTE_MS = 60 * 1000
HOUR_MS = 60 * MINUTE_MS
DAY_MS = 24 * HOUR_MS
MAX_SCHEDULES = 20
MAX_SCHEDULE_RUNS = 50
MAX_EXCERPT_BYTES = 256
MAX_CWD_LABEL_BYTES = 1024
SCHEDULE_ACTS = ("pause", "resume", "renew", "let_end", "end")
SCHEDULE_PAUSED_FOR = ("by owner", "sender removed")
# What a due run waits for, and why one is missed besides.
SCHEDULE_WAITS_FOR = ("no agent running", "agent not ready", "agent working", "host not ready")
SCHEDULE_MISSED_FOR = SCHEDULE_WAITS_FOR + ("run not over", "by owner")


def excerpt(text):
    """The first 256 bytes of a text, cut at a character."""
    return text.encode()[:MAX_EXCERPT_BYTES].decode(errors="ignore")


def every_ok(ms):
    return safe_int(ms) and HOUR_MS <= ms <= 30 * DAY_MS


def length_ok(ms, every_ms):
    """1 day to 90 days, and longer than the interval: two runs at least."""
    return safe_int(ms) and DAY_MS <= ms <= 90 * DAY_MS and ms > every_ms


def run_ms_ok(ms):
    return safe_int(ms) and MINUTE_MS <= ms <= DAY_MS


def schedule_text_ok(text):
    """A task's text (§16.7): at most 17 KiB, not blank, no control character
    but a line feed and a tab. Its rendered prompt is then always within
    32,768 bytes: framing adds one byte to a line that looks like Atem's own,
    which is five bytes at least, and lines of its own of a fixed length."""
    return isinstance(text, str) and len(text.encode()) <= MAX_TASK_PROMPT_BYTES and any(c not in WHITE_SPACE for c in text) and _clean(text)


def excerpt_ok(text):
    return isinstance(text, str) and 1 <= len(text.encode()) <= MAX_EXCERPT_BYTES and _clean(text)


def member_ok(principal):
    """A member device's principal: `member:<device_id>`."""
    form, _, device = principal.partition(":") if isinstance(principal, str) else ("", "", "")
    return form == "member" and _opaque_id(device)


def live_session_ok(value):
    return _item_members(value, ["session_id", "process_gen"]) is None and _session_id(value["session_id"]) and is_uuid(value["process_gen"], 4)


def schedule_request_why(message):
    """A whole `schedule_list`, `schedule_get`, `schedule_put` or
    `schedule_act` request (§16.5): why its `data` is refused, or None. The
    op's exact members (never null), v 1, a UUID v4 id, the host triple; then
    UUID v4s, a put's text and run length, `timing` and `session` with `rev`
    0, no `session` with another `rev`; an act's `rev` from 1."""
    if not (isinstance(message, dict) and sorted(message) == ["data", "type"] and message["type"] == "session"):
        return "not a session message"
    d = message["data"]
    named = ["v", "op", "id", "host", "schedule_id", "request_id", "rev"]
    shapes = {
        "schedule_list": (["v", "op", "id", "host"], []),
        "schedule_get": (["v", "op", "id", "host", "schedule_id"], []),
        "schedule_put": (named + ["text", "run_ms"], ["timing", "session"]),
        "schedule_act": (named + ["act"], []),
    }
    op = d.get("op") if isinstance(d, dict) else None
    if not isinstance(op, str) or op not in shapes:
        return "op" if isinstance(d, dict) else "not an object"
    why = _item_members(d, *shapes[op])
    if why:
        return why
    if type(d["v"]) is not int or d["v"] != 1:
        return "v"
    if not is_uuid(d["id"], 4):
        return "id"
    if not host_target_ok(d["host"]):
        return "host"
    for key in ("schedule_id", "request_id"):
        if key in d and not is_uuid(d[key], 4):
            return key
    if "rev" in d and not safe_int(d["rev"], 1 if op == "schedule_act" else 0):
        return "rev"
    if op == "schedule_act":
        return None if d["act"] in SCHEDULE_ACTS else "act"
    if op != "schedule_put":
        return None
    if ("session" in d) != (d["rev"] == 0):
        return "session"
    if d["rev"] == 0 and "timing" not in d:
        return "timing"
    if not schedule_text_ok(d["text"]):
        return "text"
    if not run_ms_ok(d["run_ms"]):
        return "run_ms"
    if "timing" in d:
        timing = d["timing"]
        if _item_members(timing, ["every_ms", "length_ms"], ["first_at"]):
            return "timing"
        if not (every_ok(timing["every_ms"]) and length_ok(timing["length_ms"], timing["every_ms"]) and safe_int(timing.get("first_at", 0))):
            return "timing"
    return None if "session" not in d or live_session_ok(d["session"]) else "session"


def schedule_run_why(value):
    """A run (§16.6): `{task_id, due_at, status, reason?, at, answer?}`, the
    status and reason of a receipt (§7), a part of its answer only when it is
    Completed."""
    why = _item_members(value, ["task_id", "due_at", "status", "at"], ["reason", "answer"])
    if why:
        return why
    # A receipt's state; its counter isn't here.
    state = item_state_read({**value, "n": 1})
    if isinstance(state, str):
        return state
    why = item_state_why("task", state[0], state[1], 1, True)
    if why:
        return why
    if not is_uuid(value["task_id"], 4):
        return "task_id"
    for key in ("due_at", "at"):
        if not safe_int(value[key]):
            return key
    if "answer" in value and not (state[0] == "completed" and excerpt_ok(value["answer"])):
        return "answer"
    return None


def schedule_why(value):
    """A schedule (§16.6): exactly its members; each within its rule and, as
    §16.1 to §16.4 have it, `reason` only beside `paused`, `next_at` and
    `waits` only while `active` (a paused one has no due runs, an ended one
    none), `asks_renewal` only when `renew` is allowed, and that never once
    it ended; `ended`, `{at, by}`, exactly once it did, `by` `time` or the
    member device that ended it."""
    why = _item_members(
        value,
        [
            "schedule_id", "rev", "sender", "agent", "text", "every_ms", "length_ms", "run_ms", "starts_at", "ends_at",
            "state", "asks_renewal", "may_renew", "done", "failed", "missed", "failures",
        ],
        ["reason", "ended", "next_at", "waits", "last", "last_missed"],
    )
    if why:
        return why
    agent = value["agent"]
    if (
        _item_members(agent, ["provider", "cwd_label"], ["session"])
        or not _opaque_id(agent["provider"])
        or not (isinstance(agent["cwd_label"], str) and len(agent["cwd_label"].encode()) <= MAX_CWD_LABEL_BYTES)
        or not ("session" not in agent or live_session_ok(agent["session"]))
    ):
        return "agent"
    if not is_uuid(value["schedule_id"], 4):
        return "schedule_id"
    if not safe_int(value["rev"], 1):
        return "rev"
    if not member_ok(value["sender"]):
        return "sender"
    if not excerpt_ok(value["text"]):
        return "text"
    if not every_ok(value["every_ms"]):
        return "every_ms"
    if not length_ok(value["length_ms"], value["every_ms"]):
        return "length_ms"
    if not run_ms_ok(value["run_ms"]):
        return "run_ms"
    for key in ("starts_at", "ends_at", "next_at", "done", "failed", "missed", "failures"):
        if key in value and not safe_int(value[key]):
            return key
    if value["ends_at"] <= value["starts_at"]:
        return "ends_at"
    state = value["state"]
    if state not in ("active", "paused", "ended"):
        return "state"
    if ("reason" in value) != (state == "paused") or value.get("reason", "by owner") not in SCHEDULE_PAUSED_FOR:
        return "reason"
    if ("ended" in value) != (state == "ended"):
        return "ended"
    if state == "ended":
        ended = value["ended"]
        if _item_members(ended, ["at", "by"]) or not safe_int(ended["at"]) or not (ended["by"] == "time" or member_ok(ended["by"])):
            return "ended"
    for key in ("asks_renewal", "may_renew"):
        if type(value[key]) is not bool:
            return key
    if value["may_renew"] and state == "ended":
        return "may_renew"
    if value["asks_renewal"] and not value["may_renew"]:
        return "asks_renewal"
    if "next_at" in value and state != "active":
        return "next_at"
    for key, reasons in (("waits", SCHEDULE_WAITS_FOR), ("last_missed", SCHEDULE_MISSED_FOR)):
        if key in value:
            due = value[key]
            if _item_members(due, ["due_at", "reason"]) or not safe_int(due["due_at"]) or due["reason"] not in reasons:
                return key
    if "waits" in value and state != "active":
        return "waits"
    return "last" if "last" in value and schedule_run_why(value["last"]) else None


def schedule_result_why(value):
    """A result's body: `{kind: "schedules", schedules}`, at most 20, each
    once; or `{kind: "schedule", schedule}`, with `text` and `runs` together:
    the whole text, whose start is the one the schedule shows, and at most 50
    runs, each once."""
    kind = value.get("kind") if isinstance(value, dict) else None
    if kind == "schedules":
        why = _item_members(value, ["kind", "schedules"])
        if why:
            return why
        listed = value["schedules"]
        if not isinstance(listed, list) or len(listed) > MAX_SCHEDULES:
            return "schedules"
        why = next(filter(None, map(schedule_why, listed)), None)
        return why or ("schedules" if len({v["schedule_id"] for v in listed}) < len(listed) else None)
    if kind != "schedule":
        return "kind"
    why = _item_members(value, ["kind", "schedule"], ["text", "runs"]) or schedule_why(value["schedule"])
    if why:
        return why
    if ("text" in value) != ("runs" in value):
        return "members"
    if "text" not in value:
        return None
    runs = value["runs"]
    if not isinstance(runs, list) or len(runs) > MAX_SCHEDULE_RUNS:
        return "runs"
    why = next(filter(None, map(schedule_run_why, runs)), None)
    if why:
        return why
    if not schedule_text_ok(value["text"]) or excerpt(value["text"]) != value["schedule"]["text"]:
        return "text"
    return "runs" if len({v["task_id"] for v in runs}) < len(runs) else None


def schedule_result_answers(request, result):
    """Whether a result (its data, read) answers a request (the whole
    message, read): its `re` and host triple; the list for a
    `schedule_list`; else the schedule the request names, with its text and
    runs for a `schedule_get` alone, and past the `rev` a `schedule_put` or a
    `schedule_act` was accepted with (§16.6: one more with each)."""
    d, body = request["data"], result["result"]
    if result["re"] != d["id"] or result["host"] != d["host"]:
        return False
    if (d["op"] == "schedule_list") != (body["kind"] == "schedules"):
        return False
    if d["op"] == "schedule_list":
        return True
    answered = body["schedule"]
    return (
        answered["schedule_id"] == d["schedule_id"]
        and ("text" in body) == (d["op"] == "schedule_get")
        and ("rev" not in d or answered["rev"] > d["rev"])
    )


def schedule_changed_why(message):
    """The unsolicited `schedule_changed` (§16.5), a whole `session` message:
    exactly `v` 1, `op`, a UUID v4 `id` and one `schedule`."""
    data = message["data"] if isinstance(message, dict) and sorted(message) == ["data", "type"] and message["type"] == "session" else None
    if (
        _item_members(data, ["v", "op", "id", "schedule"])
        or type(data["v"]) is not int or data["v"] != 1 or data["op"] != "schedule_changed" or not is_uuid(data["id"], 4)
    ):
        return "invalid schedule_changed"
    return schedule_why(data["schedule"])


def check_schedules(file, data, report):
    """host-work/schedules-v1 (designs/messages-and-tasks.md §16): every
    schedule, request, gate, result, correlation and `schedule_changed`: each
    verdict, and each refused case's `why`, recomputed here from the rules
    above."""
    readers = {
        "schedules": ("schedule", schedule_why),
        "requests": ("message", schedule_request_why),
        "results": ("result", lambda d: item_response_why(d, schedule_result_why)),
        "schedule_changed": ("message", schedule_changed_why),
    }
    with report.case(file, "file") as case:
        case.equal(data.get("name"), "schedules-v1", "name")
        sections = [name + twin for name in readers for twin in ("", "_refused")] + ["gates", "answers"]
        case.equal(sorted(data), sorted(sections + ["name", "note"]), "exactly its sections")
    for name, (key, why_of) in readers.items():
        with report.case(file, name) as case:
            for c in data[name]:
                case.equal(why_of(c[key]), None, f"{c['name']}: read")
        with report.case(file, f"{name}_refused") as case:
            for c in data[f"{name}_refused"]:
                case.equal(why_of(c[key]), c["why"], f"{c['name']!r}")

    with report.case(file, "schedules: coverage") as case:
        read = [c["schedule"] for c in data["schedules"]]
        case.equal({(v["state"], v.get("reason")) for v in read}, {("active", None), ("paused", "by owner"), ("paused", "sender removed"), ("ended", None)}, "each state")
        case.equal({v["ended"]["by"].partition(":")[0] for v in read if "ended" in v}, {"time", "member"}, "ended by its time and by a member device")
        case.equal({(v["asks_renewal"], v["may_renew"]) for v in read}, {(False, False), (False, True), (True, True)}, "asking, let end, and neither")
        for key in ("every_ms", "length_ms", "run_ms"):
            want = {"every_ms": {HOUR_MS, 30 * DAY_MS}, "length_ms": {DAY_MS, 90 * DAY_MS}, "run_ms": {MINUTE_MS, DAY_MS}}[key]
            case.check(want <= {v[key] for v in read}, f"{key}: both limits")
        case.check(any("session" not in v["agent"] for v in read), "one no live session matches")
        case.check(any("last" not in v for v in read), "one with no run yet")
        case.check(any(0 < MAX_EXCERPT_BYTES - len(v["text"].encode()) < 4 for v in read), "a text cut before its 256th byte")
        refused = {c["why"] for c in data["schedules_refused"]}
        members = {key for v in read for key in v}
        case.check(members <= refused, "each member refused for its own rule", f"not {sorted(members - refused)}")
    with report.case(file, "requests: coverage") as case:
        asked = [c["message"]["data"] for c in data["requests"]]
        case.equal({c["feature"] for c in data["requests"]}, {SCHEDULES_FEATURE}, "the one feature")
        case.equal({d["op"] for d in asked}, {"schedule_list", "schedule_get", "schedule_put", "schedule_act"}, "each of the four")
        case.equal({d["act"] for d in asked if "act" in d}, set(SCHEDULE_ACTS), "each act")
        puts = [d for d in asked if d["op"] == "schedule_put"]
        case.equal({(d["rev"] == 0, "timing" in d, "session" in d) for d in puts}, {(True, True, True), (False, False, False), (False, True, False)}, "each form of a put")
    with report.case(file, "gates") as case:
        for g in data["gates"]:
            case.equal(sorted(g), ["available", "features", "request"], f"{g.get('request')}: exactly its fields")
            case.equal(SCHEDULES_FEATURE in g["features"], g["available"], f"{g['request']} with {g['features']}")
        case.equal({(g["request"], g["available"]) for g in data["gates"]}, {(d["op"], v) for d in asked for v in (True, False)}, "each of the four, both verdicts")
    with report.case(file, "answers") as case:
        for c in data["answers"]:
            case.check(schedule_request_why(c["request"]) is None and item_response_why(c["result"], schedule_result_why) is None, f"{c['name']}: a request and a result that read")
            case.equal(schedule_result_answers(c["request"], c["result"]), c["answers"], f"{c['name']}: answers")
        case.equal({(c["request"]["data"]["op"], c["answers"]) for c in data["answers"]}, {(d["op"], v) for d in asked for v in (True, False)}, "each of the four, both verdicts")


# ------------------------------------------------- session/descriptors-v1

# SESSION_ID, OPAQUE_ID, WHITE_SPACE and safe_int are the ones above.
SESSION_STATES = ("running", "exited", "interrupted", "recovery_required", "closed", "removed")
ACTIVITIES = ("ready", "working", "waiting", "unknown")
MAX_PREVIEW_CHARS = 160


def _safe_literal(text):
    """An integer literal a session message may carry: within ±(2^53 − 1)."""
    n = int(text)
    if abs(n) > MAX_SAFE_INTEGER:
        raise NotStrict(f"unsafe integer: {text}")
    return n


def preview_ok(p):
    """A last_message preview: 1–160 scalar values on one line, words one
    space apart (no other white space, none at either end), no Cc."""
    return (
        isinstance(p, str)
        and 1 <= len(p) <= MAX_PREVIEW_CHARS
        and not p.startswith(" ")
        and not p.endswith(" ")
        and "  " not in p
        and all(unicodedata.category(c) != "Cc" and (c == " " or c not in WHITE_SPACE) for c in p)
    )


def last_message_read(v):
    """A descriptor's last_message as a client reads it: its four fields when
    each holds what a host may write (unknown fields left out), else None."""
    if not isinstance(v, dict):
        return None
    ok = (
        isinstance(v.get("message_id"), str)
        and re.fullmatch(OPAQUE_ID, v["message_id"]) is not None
        and isinstance(v.get("role"), str)
        and v["role"] in ("user", "assistant")
        and safe_int(v.get("at"))
        and preview_ok(v.get("preview"))
    )
    return {k: v[k] for k in ("message_id", "role", "at", "preview")} if ok else None


def has_lone_surrogate(v):
    """Whether a string anywhere in `v` (a key too) holds a lone surrogate:
    strict JSON, which a session message is read as first, refuses one."""
    if isinstance(v, str):
        return any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, dict):
        return any(has_lone_surrogate(k) or has_lone_surrogate(x) for k, x in v.items())
    if isinstance(v, list):
        return any(has_lone_surrogate(x) for x in v)
    return False


def descriptor_read(text):
    """A descriptor's text as a client reads it: None when it is refused (not
    strict JSON: a duplicate key, a lone surrogate or an unsafe integer
    literal anywhere, checked first; a v1 field missing or broken, or a
    group_id that is no lowercase UUID v4, null included), else its
    optional fields as read, a value the reader doesn't know read as
    absent."""
    try:
        d = json.loads(text, object_pairs_hook=_no_duplicates, parse_int=_safe_literal, parse_constant=_no_constant)
    except (ValueError, NotStrict):
        return None
    if has_lone_surrogate(d):
        return None
    required = ("session_id", "process_gen", "provider", "cwd_label", "state", "activity", "activity_since", "controller", "capabilities", "created_at")
    if not isinstance(d, dict) or any(k not in d for k in required):
        return None
    controller = d["controller"]
    ok = (
        isinstance(d["session_id"], str)
        and re.fullmatch(SESSION_ID, d["session_id"]) is not None
        and isinstance(d["process_gen"], str)
        and re.fullmatch(UUID_V4, d["process_gen"]) is not None
        and isinstance(d["provider"], str)
        and isinstance(d["cwd_label"], str)
        and isinstance(d["state"], str)
        and d["state"] in SESSION_STATES
        and isinstance(d["activity"], str)
        and d["activity"] in ACTIVITIES
        and safe_int(d["activity_since"])
        and safe_int(d["created_at"])
        and (
            controller is None
            or (
                isinstance(controller, dict)
                and isinstance(controller.get("controller_session"), str)
                and re.fullmatch(UUID_V4, controller["controller_session"]) is not None
                and safe_int(controller.get("lease_epoch"))
            )
        )
        and isinstance(d["capabilities"], list)
        and all(isinstance(c, str) for c in d["capabilities"])
    )
    if "group_id" in d:
        ok = ok and isinstance(d["group_id"], str) and re.fullmatch(UUID_V4, d["group_id"]) is not None
    if not ok:
        return None
    models = d.get("models")
    return {
        "model": d["model"] if model_name_ok(d.get("model")) else None,
        "models": models if distinct_strings(models, model_name_ok) and len(models) <= MAX_MODELS else [],
        "sign_in": "needed" if d.get("sign_in") == "needed" else None,
        "last_message": last_message_read(d.get("last_message")),
        "group_id": d.get("group_id"),
    }


def check_session_descriptors(file, data, report):
    """session/descriptors-v1: every case read with the readers above
    (refused, or its optional fields as read), and what the cases cover."""
    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "session.last_message"), "name, kind, requires")
    with report.case(file, "descriptors") as case:
        cases = data["cases"]

        def text_of(c):
            if "raw" in c:
                return c["raw"]
            d = dict(data["base"], **c["set"])
            for k in c.get("unset", []):
                d.pop(k)
            return json.dumps(d, ensure_ascii=False)

        reads = {c["name"]: descriptor_read(text_of(c)) for c in cases}
        for c in cases:
            got = reads[c["name"]]
            case.equal(got is not None, c["valid"], f"{c['name']}: {'read' if c['valid'] else 'refused'}")
            if c["valid"] and got is not None:
                case.equal(got, c["read"], f"{c['name']}: as read")
        kept = [c for c in cases if c["valid"] and c["read"]["last_message"] is not None]
        for role in ("user", "assistant"):
            case.check(any(c["read"]["last_message"]["role"] == role for c in kept), f"a {role} last_message read")
        case.check(any(len(c["read"]["last_message"]["preview"]) == MAX_PREVIEW_CHARS for c in kept), "a preview of 160 scalars read")
        absent = [c for c in cases if c["valid"] and "last_message" in c.get("set", {}) and c["read"]["last_message"] is None]
        for field in ("message_id", "role", "at", "preview"):
            case.check(any(isinstance(c["set"]["last_message"], dict) and field not in c["set"]["last_message"] for c in absent), f"no {field}: absent")
        case.check(any(c["set"]["last_message"] is None for c in absent), "null: absent")
        case.check(any("raw" in c and c["valid"] for c in cases), "a fraction at: absent")
        case.check(any(not c["valid"] for c in cases), "a broken v1 field refused")
        case.check(any(c["valid"] and c["read"]["group_id"] for c in cases), "a group_id read")
        case.check(any(not c["valid"] and "group_id" in c.get("set", {}) and c["set"]["group_id"] is None for c in cases), "a group_id null refused")
        for what in ("\\ud800", '"preview":"Run","preview"', "9007199254740992"):
            case.check(any(not c["valid"] and what in c.get("raw", "") for c in cases), f"strict JSON first: {what} refused")


# ----------------------------------------------------- session/submit-v1

SUBMIT_KINDS = ("prompt", "interrupt", "stop", "approval", "approval_rule_revoke", "model")
# The deliver modes a host takes; any other value is refused.
DELIVER_MODES = ("queue",)
MAX_CHAT_FILES = 10


def string_list(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def submit_verdicts(data):
    """A submit's `deliver` and a prompt's `files` (session-v1 §6), by these
    rules: deliver is absent, or a JSON string, and files, in a prompt's
    payload beside text, absent or a list of strings, else the message
    doesn't decode; a host refuses a deliver other than queue, or
    beside a kind other than prompt, and files that aren't 1 to 10 different
    UUID v4s (invalid_request), before any lease check; a lease epoch nobody
    holds is stale_lease; files, which this host has none of, are
    files_not_ready; else accepted. command, in a prompt's payload, is absent
    or exactly two strings, and an interrupt's and a stop's payload is empty,
    else it doesn't decode; a `!` command has no verdict here (None), only
    `chat_command_breaks`. Returns (decodes, deliver, host)."""
    if data["kind"] not in SUBMIT_KINDS:
        return False, None, None
    if "deliver" in data and not isinstance(data["deliver"], str):
        return False, None, None
    files = None
    if data["kind"] == "prompt":
        if not set(data["payload"]) <= {"text", "files", "command"} or not isinstance(data["payload"].get("text"), str):
            return False, None, None
        if "files" in data["payload"]:
            files = data["payload"]["files"]
            if not string_list(files):
                return False, None, None
        if "command" in data["payload"]:
            command = data["payload"]["command"]
            if not isinstance(command, dict) or set(command) != {"statement", "signature"} or not string_list(list(command.values())):
                return False, None, None
    elif data["kind"] in ("interrupt", "stop") and data["payload"] != {}:
        return False, None, None
    deliver = data.get("deliver")
    if is_chat_command(data):
        return True, deliver, None
    if deliver is not None and (deliver not in DELIVER_MODES or data["kind"] != "prompt"):
        return True, deliver, "invalid_request"
    if files is not None and not (1 <= len(files) <= MAX_CHAT_FILES and len(set(files)) == len(files) and all(is_uuid(i, 4) for i in files)):
        return True, deliver, "invalid_request"
    if "lease_epoch" in data["binding"]:
        return True, deliver, "stale_lease"
    return True, deliver, "accepted" if files is None else "files_not_ready"


def is_chat_command(data):
    """A prompt whose text is a `!` command, or that carries a `command`."""
    return data["kind"] == "prompt" and (is_chat_command_text(data["payload"]["text"]) or "command" in data["payload"])


def is_chat_command_text(text):
    """The first character that shows something is `!`."""
    seen = [c for c in text if not display_name_blank_like(c)]
    return seen[:1] == ["!"]


def chat_command_breaks(data, own_device):
    """The first rule that the submit of a `!` command breaks (session-v1
    R9.19), its statement's reader included, or None."""
    payload = data["payload"]
    command = payload.get("command")
    if own_device and command is None:
        return "a ! command needs its confirmation"
    why = chat_command_text_breaks(payload["text"])
    if why:
        return why
    if "files" in payload:
        return "a ! command takes no files"
    if "deliver" in data:
        return "a ! command never waits"
    if command is None:
        return None
    raw = {}
    for field in ("statement", "signature"):
        try:
            raw[field] = base64.b64decode(command[field], validate=True)
        except ValueError:
            return field
    fields, why = command_read(raw["statement"])
    return why or (None if fields["kind"] == "chat" else "the statement's kind isn't chat")


def check_session_submit(file, data, report):
    """session/submit-v1: each case's verdicts by `submit_verdicts`, its
    payload digest (sha256 of the payload's JCS, with files, never with
    deliver), and what the cases cover."""
    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "chat.queue"), "name, kind, requires")
    with report.case(file, "submits") as case:
        for c in data["cases"]:
            d = dict(data["base"], **c["set"])
            for k in c["unset"]:
                d.pop(k)
            decodes, deliver, host = submit_verdicts(d)
            case.equal(decodes, c["decodes"], f"{c['name']}: decodes")
            if not (decodes and c["decodes"]):
                continue
            case.equal(deliver, c["deliver"], f"{c['name']}: deliver")
            case.equal(host, c["host"], f"{c['name']}: host")
            rules = {who: chat_command_breaks(d, who == "own_device") for who in ("own_device", "service")} if is_chat_command(d) else None
            case.equal(rules, c.get("chat_command"), f"{c['name']}: a ! command's rules")
            digest = hashlib.sha256(jcs(d["payload"]).encode()).hexdigest()
            case.equal(digest, c["payload_digest"], f"{c['name']}: payload digest")
        names = {c["name"] for c in data["cases"]}
        case.check({"prompt", "prompt_queue", "deliver_unknown", "deliver_force_send"} <= names, "a prompt with and without deliver, and other values of it")
        undecoded = [c["set"] for c in data["cases"] if not c["decodes"]]
        case.check(sum("deliver" in s for s in undecoded) >= 5, "deliver's other types refused")
        case.check(sum("files" in s.get("payload", {}) for s in undecoded) >= 3, "files' other types refused")
        case.check(sum("command" in s.get("payload", {}) for s in undecoded) >= 8, "command's other shapes refused")
        told = {why for c in data["cases"] for why in c.get("chat_command", {}).values()}
        for why in (None, "needs its confirmation", "starts with the !", "is empty", "takes no files", "never waits"):
            case.check((why and f"a ! command {why}") in told, f"a ! command: {why}")
        case.check({"a command is one line", "statement", "signature", "the statement's kind isn't chat"} <= told, "the other rules of a ! command")
        case.check({c.get("host") for c in data["cases"]} >= {"accepted", "invalid_request", "files_not_ready", "stale_lease"}, "every host verdict")
        named = [(c["set"]["payload"], c["host"]) for c in data["cases"] if c["decodes"] and "files" in c["set"].get("payload", {})]
        case.check(any(p["text"] == "" and host == "files_not_ready" for p, host in named), "files without a text")
        for n, want in ((0, "invalid_request"), (MAX_CHAT_FILES, "files_not_ready"), (MAX_CHAT_FILES + 1, "invalid_request")):
            case.check(any(len(p["files"]) == n and host == want for p, host in named), f"{n} files: {want}")


# ------------------------------------------------------- session/files-v1

MAX_FILE_BYTES = 50 * 1024 * 1024
PIECE_BYTES = 96 * 1024
MAX_FILE_NAME_BYTES = 255
CHAT_FILE_FIELDS = ("file_id", "name", "size", "digest", "media_type")


def hidden_in_a_name(c):
    """What no file's name holds: Cc, Cf, Zl and Zp."""
    return unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")


def chat_file_breaks(f):
    """The first field of a described file that breaks its rule (session-v1
    §6 "Files"), or None."""
    name = f["name"]
    rules = {
        "file_id": is_uuid(f["file_id"], 4),
        "name": 1 <= len(name.encode()) <= MAX_FILE_NAME_BYTES and name not in (".", "..") and "/" not in name and not any(map(hidden_in_a_name, name)) and unicodedata.is_normalized("NFC", name),
        "size": 0 <= f["size"] <= MAX_FILE_BYTES,
        "digest": re.fullmatch(r"[0-9a-f]{64}", f["digest"]) is not None,
        "media_type": re.fullmatch(r"[\x20-\x7e]{1,127}", f["media_type"]) is not None,
    }
    return next((field for field in CHAT_FILE_FIELDS if not rules[field]), None)


def chat_file_sent_name(disk):
    """The name a file is sent under, from its name on disk."""
    name = "".join("_" if c == "/" else c for c in disk if not hidden_in_a_name(c))
    name = unicodedata.normalize("NFC", name).strip()
    if name in ("", ".", ".."):
        return "file"
    if len(name.encode()) <= MAX_FILE_NAME_BYTES:
        return name
    stem, dot, extension = name.rpartition(".")
    tail = dot + extension
    if not stem or len(tail.encode()) > 32:
        stem, tail = name, ""
    # Whole characters only: a cut one at the end is left out.
    return stem.encode()[: MAX_FILE_NAME_BYTES - len(tail.encode())].decode(errors="ignore") + tail


def files_binding_ok(b):
    """A read's binding: whole, and without a lease_epoch."""
    t = b.get("target", {}) if isinstance(b, dict) else {}
    return (
        set(t) == {"account_id", "atem_device_id", "host_trust_gen", "session_id", "process_gen"}
        and safe_int(t["host_trust_gen"])
        and is_uuid(t["process_gen"], 4)
        and is_uuid(b.get("attachment_gen"), 4)
        and "lease_epoch" not in b
    )


def files_message_decodes(d):
    """Whether one of the files' messages has its shape; the rest of its
    rules are the host's."""
    if d["v"] != 1 or not is_uuid(d["id"], 4) or ("re" in d and not is_uuid(d["re"], 4)):
        return False
    text = lambda *fields: all(isinstance(d.get(f), str) for f in fields)
    if d["op"] == "file_open":
        f = d.get("file")
        described = isinstance(f, dict) and set(f) >= set(CHAT_FILE_FIELDS)
        return files_binding_ok(d.get("binding")) and described and safe_int(f["size"]) and all(isinstance(f[k], str) for k in CHAT_FILE_FIELDS if k != "size")
    if d["op"] == "file_put":
        return files_binding_ok(d.get("binding")) and text("file_id", "data") and safe_int(d.get("offset"))
    if d["op"] == "file_drop":
        return files_binding_ok(d.get("binding")) and text("file_id")
    if d["op"] == "file_state":
        return is_uuid(d.get("file_id"), 4) and safe_int(d.get("received")) and isinstance(d.get("ready"), bool)
    if d["op"] == "file_get":
        return files_binding_ok(d.get("binding")) and text("file_id") and safe_int(d.get("offset"))
    if d["op"] == "file_data":
        return is_uuid(d.get("file_id"), 4) and safe_int(d.get("offset")) and text("data")
    return d["op"] == "error" and text("code") and string_list(d.get("file_ids", []))


def check_session_files(file, data, report):
    """session/files-v1: the limits, each described file's first broken
    field, each disk name's sent name and each message's verdict, derived
    here, and what the cases cover."""
    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "files"), "name, kind, requires")
        case.equal(data["limits"], {"file_bytes": MAX_FILE_BYTES, "files": MAX_CHAT_FILES, "piece_bytes": PIECE_BYTES}, "limits")
    with report.case(file, "files") as case:
        for c in data["files"]:
            case.equal(chat_file_breaks(c["file"]), c["breaks"], f"{c['name']}: {c['breaks'] or 'sent'}")
        case.equal({c["breaks"] for c in data["files"]}, {None, *CHAT_FILE_FIELDS}, "every field broken, and none")
        good = [c["file"] for c in data["files"] if c["breaks"] is None]
        case.check({0, MAX_FILE_BYTES} <= {f["size"] for f in good}, "an empty file and the largest")
        case.check(any(len(f["name"].encode()) == MAX_FILE_NAME_BYTES for f in good), "the longest name")
    with report.case(file, "names") as case:
        # As session/identity-v1: this checker's Unicode data may be older.
        unassigned = sorted({f"U+{ord(c):04X}" for n in data["names"] for c in n["disk"] if unicodedata.category(c) == "Cn"})
        case.equal(unassigned, [], "every character assigned in this checker's Unicode data")
        for c in data["names"]:
            case.equal(chat_file_sent_name(c["disk"]), c["sent"], c["name"])
            case.equal(chat_file_breaks(dict(data["files"][0]["file"], name=c["sent"])), None, f"{c['name']}: a good name")
        case.check(any(c["disk"] == c["sent"] and not c["disk"].isascii() for c in data["names"]), "a name kept in another script")
        case.check(any(unicodedata.normalize("NFC", c["disk"]) == c["sent"] != c["disk"] for c in data["names"]), "a decomposed name composed")
    with report.case(file, "messages") as case:
        for c in data["messages"]:
            case.equal(files_message_decodes(c["data"]), c["decodes"], f"{c['name']}: {'decodes' if c['decodes'] else 'refused'}")
        for op in ("file_open", "file_put", "file_drop", "file_state", "file_get", "file_data", "error"):
            verdicts = {c["decodes"] for c in data["messages"] if c["data"]["op"] == op}
            case.equal(verdicts, {True, False}, f"{op}: read and refused")
        codes = {c["data"]["code"] for c in data["messages"] if c["data"]["op"] == "error" and c["decodes"]}
        case.equal(codes, {"no_space", "digest_mismatch", "files_not_ready", "file_gone", "file_changed"}, "the five errors")


# --------------------------------------------------- session/approvals-v1

CARD_FIELDS = {"v", "op", "id", "approval_id", "session_id", "process_gen", "tool", "summary", "created_at", "always_rules"}
ANSWER_PROBLEMS = {
    "unknown_option": "no such option",
    "nothing": "a question has no answer",
    "text_empty": "the text is empty",
    "text_too_long": "the text is over 2048 bytes",
    "text_character": "the text has a control character",
    "too_many": "one option or a text, not more",
}


def shown_text(v, low, high, spaces=""):
    """`low` to `high` bytes of UTF-8 with no control character but `spaces`."""
    return isinstance(v, str) and low <= len(v.encode()) <= high and not any(unicodedata.category(c) == "Cc" and c not in spaces for c in v)


def question_breaks(q):
    """The field of a question that breaks its rule, or None."""
    if not isinstance(q, dict) or not isinstance(q.get("multi_select"), bool) or not isinstance(q.get("options"), list):
        return "form"
    options = q["options"]
    if not all(isinstance(q.get(f), str) for f in ("header", "question")) or not all(isinstance(o, dict) and isinstance(o.get(f), str) for o in options for f in ("label", "description")):
        return "form"
    if not shown_text(q["header"], 0, 64):
        return "header"
    if not shown_text(q["question"], 1, 2048, "\n"):
        return "question"
    if not 1 <= len(options) <= 8:
        return "options count"
    for o in options:
        if not shown_text(o["label"], 1, 256):
            return "label"
        if not shown_text(o["description"], 0, 1024, "\n"):
            return "description"
    return None


def card_breaks(m):
    """What breaks the rule of an `approval_request` (session-v1 §6a), `form`
    for a missing field or a value of another type, or None. Unknown fields are
    ignored."""
    d = m["data"]
    if m["type"] != "session" or d["v"] != 1 or d["op"] != "approval_request" or not CARD_FIELDS <= set(d):
        return "form"
    if not all(is_uuid(d[f], 4) for f in ("id", "approval_id", "process_gen")) or not re.fullmatch(SESSION_ID, d["session_id"]) or not safe_int(d["created_at"]):
        return "form"
    if not shown_text(d["tool"], 1, 128):
        return "tool"
    if not shown_text(d["summary"], 0, 512):
        return "summary"
    # `null` is no value of either: a field is there, or it isn't.
    if "questions" in d and not isinstance(d["questions"], list) or "plan" in d and not isinstance(d["plan"], str):
        return "form"
    asks = [f for f in ("questions", "plan") if f in d]
    if asks and d["always_rules"]:
        return "always_rules beside a question or a plan"
    if len(asks) == 2:
        return "questions and plan"
    if "plan" in d:
        return None if shown_text(d["plan"], 1, 32 * 1024, "\n\t") else "plan"
    if "questions" not in d:
        return None
    broken = [question_breaks(q) for q in d["questions"]]
    if "form" in broken:
        return "form"
    if not 1 <= len(broken) <= 4:
        return "questions count"
    return next((b for b in broken if b), None)


def answer_problem(answer, count, multi):
    """What keeps an answer from a question of `count` options, the first that
    applies, or None."""
    options, text = answer["options"], answer.get("text")
    if any(n >= count for n in options) or any(a >= b for a, b in zip(options, options[1:])):
        return "unknown_option"
    if not options and text is None:
        return "nothing"
    if text is not None and not shown_text(text, 1, 2048, "\n\t"):
        return "text_empty" if text == "" else "text_too_long" if len(text.encode()) > 2048 else "text_character"
    if not multi and len(options) + (text is not None) > 1:
        return "too_many"
    return None


def answer_form(a):
    return isinstance(a, dict) and {"options"} <= set(a) <= {"options", "text"} and isinstance(a["options"], list) and all(safe_int(n) for n in a["options"]) and ("text" not in a or isinstance(a["text"], str))


def approval_payload_decodes(p):
    """Whether the payload of an approval's answer has its form: what no card
    could take isn't one."""
    decision = p.get("decision")
    beside = {"allow_always": {"rule_id"}, "answer": {"answers"}}.get(decision, set())
    if decision not in ("allow_once", "allow_always", "deny", "answer") or not is_uuid(p.get("approval_id"), 4):
        return False
    more = set(p) - {"approval_id", "decision"}
    if decision == "deny":
        return more <= {"message"} and shown_text(p.get("message", ""), 0, 2048, "\n\t")
    if more != beside:
        return False
    if decision == "allow_always":
        return isinstance(p["rule_id"], str)
    if decision == "allow_once":
        return True
    answers = p["answers"]
    # Eight options of a question that takes several: the most any card has.
    return isinstance(answers, list) and 1 <= len(answers) <= 4 and all(answer_form(a) and answer_problem(a, 8, True) is None for a in answers)


def answer_refused(p, card):
    """The detail of a host that refuses a payload its card can't take, or
    None."""
    questions = card.get("questions")
    if p["decision"] == "answer":
        if questions is None:
            return "this approval asks no question"
        if len(p["answers"]) != len(questions):
            return "one answer for each question"
        problems = [answer_problem(a, len(q["options"]), q["multi_select"]) for a, q in zip(p["answers"], questions)]
        return next((ANSWER_PROBLEMS[x] for x in problems if x), None)
    if questions is not None and p["decision"] == "allow_once":
        return "a question needs an answer"
    return None


def check_session_approvals(file, data, report):
    """session/approvals-v1: every verdict derived here, and what the cases
    cover."""
    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "approvals"), "name, kind, requires")
    with report.case(file, "cards") as case:
        for c in data["read"]:
            case.equal(card_breaks(c["message"]), None, f"{c['name']}: read")
        for c in data["refused"]:
            why = "form" if c["why"] is None else c["why"].removeprefix("invalid ")
            case.equal(card_breaks(c["message"]), why, f"{c['name']}: refused")
        read = [c["message"]["data"] for c in data["read"]]
        questions = [q for d in read for q in d.get("questions", [])]
        case.check(any("questions" not in d and "plan" not in d for d in read), "a card with neither")
        case.check({len(d["questions"]) for d in read if "questions" in d} >= {1, 4}, "one question and four")
        case.check({len(q["options"]) for q in questions} >= {1, 8}, "one option and eight")
        case.check(any(len(d.get("plan", "").encode()) == 32 * 1024 for d in read), "the longest plan")
        broken = {"questions and plan", "always_rules beside a question or a plan", "questions count", "options count", "header", "question", "label", "description", "plan", "form"}
        case.check({card_breaks(c["message"]) for c in data["refused"]} >= broken, "every rule broken")
    with report.case(file, "problems") as case:
        for c in data["problems"]:
            q = c["question"]
            case.equal(question_breaks(q), None, f"{c['name']}: its question")
            case.equal(answer_problem(c["answer"], len(q["options"]), q["multi_select"]), c["problem"], c["name"])
        case.equal({c["problem"] for c in data["problems"]}, {None, *ANSWER_PROBLEMS}, "every problem, and none")
    with report.case(file, "payloads") as case:
        for c in data["payloads"]:
            case.equal(approval_payload_decodes(c["payload"]), c["decodes"], f"{c['name']}: {'decodes' if c['decodes'] else 'refused'}")
    with report.case(file, "answers") as case:
        cards = {c["name"]: c["message"]["data"] for c in data["read"]}
        for c in data["answers"]:
            case.check(approval_payload_decodes(c["payload"]), f"{c['name']}: decodes")
            case.equal(answer_refused(c["payload"], cards[c["card"]]), c["refused"], c["name"])
        taken = {(c["card"], c["payload"]["decision"]) for c in data["answers"] if c["refused"] is None}
        case.check(taken >= {("question", "answer"), ("question", "deny"), ("plan", "allow_once"), ("plan", "deny")}, "each way to answer")


# -------------------------------------------------------- session/load-v1


def load_breaks(m):
    """The field of a `load` (session-v1 R9.18) that breaks its rule, `fields`
    for a missing or an unknown one or another op or version, or None."""
    d = m["data"]
    if set(d) != {"v", "op", "id", "cpu", "cpu_long", "memory", "disks"} or d["v"] != 1 or d["op"] != "load":
        return "fields"
    # In Python a boolean is an int.
    percent = lambda n: type(n) is int and 0 <= n <= 100
    disks = d["disks"]
    rules = {
        "id": is_uuid(d["id"], 4),
        "cpu": d["cpu"] is None or percent(d["cpu"]),
        "cpu_long": d["cpu_long"] is False or (d["cpu_long"] is True and d["cpu"] is not None),
        "memory": d["memory"] is None or percent(d["memory"]),
        "disks": isinstance(disks, dict) and all(re.fullmatch(SESSION_ID, sid) and percent(n) for sid, n in disks.items()),
    }
    return next((field for field, ok in rules.items() if not ok), None)


def check_session_load(file, data, report):
    """session/load-v1: each message's verdict by `load_breaks`, and what the
    cases cover."""
    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "load"), "name, kind, requires")
    with report.case(file, "messages") as case:
        for c in data["read"]:
            case.equal(load_breaks(c["message"]), None, f"{c['name']}: read")
        for c in data["refused"]:
            case.equal(load_breaks(c["message"]), c["why"], f"{c['name']}: refused")
        read = [c["message"]["data"] for c in data["read"]]
        for field in ("cpu", "memory"):
            case.check({None, 0, 100} <= {d[field] for d in read}, f"{field} not known, 0 and 100")
        case.check({len(d["disks"]) for d in read} >= {0, 1, 2}, "no disk, one and two")
        case.check(any(d["cpu_long"] for d in read), "a CPU busy for long")
        case.equal({c["why"] for c in data["refused"]}, {"fields", "id", "cpu", "cpu_long", "memory", "disks"}, "every field broken")


# ---------------------------------------------------- session/commands-v1

COMMAND_FIELDS = (
    "account", "signer", "host_id", "channel_id", "age_ms", "kind", "session_id", "process_gen", "run_id", "text",
)
COMMAND_RUN_FIELDS = {"run_id", "device_id", "text", "started_at", "ended_at", "elapsed_ms", "state", "exit_code", "size"}
COMMAND_ID = r"[A-Za-z0-9._:-]{1,128}"
DOESNT_FIT = ("forbidden", "the signature doesn't fit")
# Each message's fields after `v`, `op` and `id`; `commands` and `command`
# have a `re` too when they answer.
COMMAND_KEYS = {
    "command_open": {"session_id"},
    "command_run": {"statement", "signature"},
    "command_stop": {"session_id", "run_id"},
    "command_read": {"session_id", "run_id", "from"},
    "commands": {"on"},
    "command": {"session_id", "run"},
    "command_runs": {"re", "session_id", "runs"},
    "command_text": {"re", "run_id", "from", "text", "next"},
}


def command_control(text):
    """A control character other than line feed and tab."""
    return any(unicodedata.category(c) == "Cc" and c not in "\n\t" for c in text)


def command_hidden(text):
    """A character that shows as nothing, a space aside, where a display name
    has none either; or a joiner or a variation selector beside ASCII."""
    tags = display_name_tags(text)
    for i, c in enumerate(text):
        if c in "\n\t" or unicodedata.category(c) == "Zs" or not display_name_blank_like(c):
            continue
        base = i - 1
        if c in "\u200c\u200d":
            in_place = display_name_joiner_in_place(text, tags, i) and not text[i + 1].isascii()
            while in_place and display_name_attached(text[base]):
                base -= 1
        elif in_ranges(c, VARIATION_SELECTORS):
            in_place = i > 0 and display_name_visible(text[base])
        else:
            in_place = tags[i]
        if not in_place or not tags[i] and text[base].isascii():
            return True
    return False


COMMAND_EMPTY_GLYPHS = {0x1D159, 0x13441, 0x13442, 0x16FE4, 0xFFFC, *range(0xFDD0, 0xFDF0)}


def command_blank_after_backslash(text):
    """A line that seems joined to the next, but has blanks after its last
    backslash."""
    for line in text.split("\n")[:-1]:
        end = line.rstrip(" \t")
        if end != line and (len(end) - len(end.rstrip("\\"))) % 2:
            return True
    return False


def command_misread(text):
    """An empty glyph; a combining mark on no character, or on one of ASCII's
    that is no letter or digit (a Quran's pause mark has its place between two
    spaces); or a mark that only joins letters, on any of ASCII's."""
    base = "\n"
    for i, c in enumerate(text):
        if ord(c) in COMMAND_EMPTY_GLYPHS or ord(c) % 0x10000 >= 0xFFFE:
            return True
        if unicodedata.category(c) not in ("Mn", "Mc", "Me"):
            base = c
        elif ord(base) < 128 and (ord(c) in (0x1039, 0x17D2, 0x2D7F, 0x1107F) or not re.match("[0-9A-Za-z]", base)):
            if not ("\u06d6" <= c <= "\u06dc" and i and text[i - 1] + text[i + 1 : i + 2] == "  "):
                return True
    return False


def command_text_breaks(text):
    if not text:
        return "text is empty"
    if len(text.encode()) > 16384:
        return "text is over 16 KiB"
    if command_control(text):
        return "text has a control character"
    if command_misread(text) or command_hidden(text):
        return "text has a hidden character"
    if any(c != " " and unicodedata.category(c) == "Zs" for c in text):
        return "text has a space other than the ordinary one"
    if command_blank_after_backslash(text):
        return "text has a space after the \\ at a line's end"
    return None


def chat_command_text_breaks(text):
    """The text of a `!` command: a command's, and one line with something after
    its sign."""
    why = command_text_breaks(text)
    if why:
        return why
    if not text.startswith("!"):
        return "a ! command starts with the !"
    if not text[1:].strip():
        return "a ! command is empty"
    return "a command is one line" if "\n" in text else None


COMMAND_PROBLEMS = {
    "text is empty": "empty",
    "text is over 16 KiB": "too_long",
    "text has a control character": "control_character",
    "text has a hidden character": "hidden_character",
    "text has a space other than the ordinary one": "other_space",
    "text has a space after the \\ at a line's end": "blank_after_backslash",
}


def command_statement(fields):
    """The bytes of the statement with these fields: `age_ms` is 8 of them."""
    return enc(["atem-command-v1"] + [u64(fields[f]) if f == "age_ms" else fields[f] for f in COMMAND_FIELDS])


def command_read(raw):
    """A command statement (session-v1 R9.19): (its fields, None) or (None,
    the reason it is refused with)."""
    if len(raw) > 32768:
        return None, "a command statement is at most 32 KiB"
    fields, rest = [], raw
    while rest:
        size = int.from_bytes(rest[:4], "big")
        if len(rest) < 4 + size:
            return None, "truncated"
        fields.append(rest[4 : 4 + size])
        rest = rest[4 + size :]
    if fields[:1] != [b"atem-command-v1"]:
        return None, "unexpected label"
    if len(fields) != 11:
        return None, "a command statement has 11 fields"
    c = {}
    for name, field in zip(COMMAND_FIELDS, fields[1:]):
        try:
            c[name] = field.decode()
        except UnicodeDecodeError:
            c[name] = None
    c["age_ms"] = int.from_bytes(fields[5], "big")
    full = lambda pattern, name: c[name] is not None and re.fullmatch(pattern, c[name]) is not None
    rules = [
        (bool(c["account"]), "account is empty or not UTF-8"),
        (full(COMMAND_ID, "signer"), "signer is outside the id rule"),
        (full(COMMAND_ID, "host_id"), "host_id is outside the id rule"),
        (full(r"[0-9a-f]{32}", "channel_id"), "channel_id isn't 32 lowercase hex characters"),
        (len(fields[5]) == 8, "age_ms isn't 8 bytes"),
        (safe_int(c["age_ms"]), "age_ms is above 2^53-1"),
        (c["kind"] in ("on", "run", "chat"), "kind isn't on, run or chat"),
    ]
    run_id = (is_uuid(c["run_id"], 4), "run_id isn't a lowercase UUID v4")
    if c["kind"] == "on":
        empty = lambda name: (c[name] == "", f"{name} isn't empty with on")
        rules += [empty("session_id"), empty("process_gen"), run_id, empty("text")]
    else:
        breaks = chat_command_text_breaks if c["kind"] == "chat" else command_text_breaks
        text = "text isn't UTF-8" if c["text"] is None else breaks(c["text"])
        rules += [
            (full(SESSION_ID, "session_id"), "session_id isn't a session id"),
            (is_uuid(c["process_gen"], 4), "process_gen isn't a lowercase UUID v4"),
            run_id,
            (text is None, text),
        ]
    why = next((why for ok, why in rules if not ok), None)
    return (None, why) if why else (c, None)


def command_rights(members, frozen, c):
    """Why the list's head refuses the signer of `c`, or None."""
    roles = members.get(c["signer"], {"roles": []})["roles"]
    if frozen:
        return DOESNT_FIT
    if "control" not in roles:
        return ("forbidden", "needs control")
    if c["kind"] == "on" and "manage" not in roles:
        return ("forbidden", "needs manage")
    return None


def command_run_breaks(run):
    if not isinstance(run, dict) or set(run) != COMMAND_RUN_FIELDS:
        return "run"
    state, code, ended = run["state"], run["exit_code"], run["ended_at"]
    rules = {
        "state": state in ("running", "exited", "stopped", "timed_out", "failed"),
        "exit_code": safe_int(code) and code < 256 if state == "exited" else code is None,
        "ended_at": ended is None if state == "running" else safe_int(ended),
        "run_id": is_uuid(run["run_id"], 4),
        "device_id": isinstance(run["device_id"], str) and re.fullmatch(COMMAND_ID, run["device_id"]) is not None,
        "text": isinstance(run["text"], str) and command_text_breaks(run["text"]) is None,
        **{field: safe_int(run[field]) for field in ("started_at", "elapsed_ms", "size")},
    }
    return next((field for field, ok in rules.items() if not ok), None)


def command_message_breaks(message):
    """The field of a `host.commands` message that breaks its rule, `fields`
    for a missing or an unknown one or another version, its statement's
    reason, or None."""
    d = message["data"]
    op = d["op"]
    if op == "commands_set":
        keys = {"on", "statement", "signature"} if d.get("on") is True else {"on"}
    else:
        keys = COMMAND_KEYS[op] | ({"re"} & set(d) if op in ("commands", "command") else set())
    if set(d) != {"v", "op", "id"} | keys or d["v"] != 1:
        return "fields"
    none = op in ("command_open", "command_runs") and d["session_id"] is None
    rules = {
        "id": lambda v: is_uuid(v, 4),
        "re": lambda v: is_uuid(v, 4),
        "run_id": lambda v: is_uuid(v, 4),
        "session_id": lambda v: none or (isinstance(v, str) and re.fullmatch(SESSION_ID, v) is not None),
        "on": lambda v: isinstance(v, bool),
        "from": safe_int,
    }
    for field, ok in rules.items():
        if field in d and not ok(d[field]):
            return field
    if "statement" in d:
        raw = {}
        for field in ("statement", "signature"):
            try:
                raw[field] = base64.b64decode(d[field], validate=True)
            except (TypeError, ValueError):
                return field
        kind = "run" if op == "command_run" else "on"
        c, why = command_read(raw["statement"])
        return why or (None if c["kind"] == kind else f"the statement's kind isn't {kind}")
    if op == "command":
        return command_run_breaks(d["run"])
    if op == "command_runs":
        runs = d["runs"]
        if not isinstance(runs, list) or len(runs) > 20 or (none and runs):
            return "runs"
        broken = [b for b in map(command_run_breaks, runs) if b]
        if broken:
            return broken[0]
        return "runs" if len({r["run_id"] for r in runs}) < len(runs) else None
    if op == "command_text":
        text = d["text"]
        if not isinstance(text, str) or len(text.encode()) > 65536 or command_control(text):
            return "text"
        return None if d["next"] == d["from"] + len(text.encode()) else "next"
    return None


def check_session_commands(file, data, report, fixtures):
    """session/commands-v1: every statement read, its signature and rights by
    the credentials vectors' device list, each refusal of the reader, the
    builder and the host, each text's problem, each age, each message's
    verdict, and what the cases cover."""
    entries = load_strict(fixtures / f"{data['inputs']['device_list']}")["entries"]
    members = {}
    for body in (entry["body"] for entry in entries):
        if body["action"] in ("genesis", "add"):
            members[body["member"]["device_id"]] = body["member"]
        elif body["action"] == "remove":
            del members[body["device_id"]]
    account, own = data["inputs"]["account"], (data["inputs"]["host_id"], data["inputs"]["channel_id"])

    def judged(c, raw, signature, principal, host, frozen):
        if frozen or principal != {"kind": "native", "device_id": c["signer"]}:
            return DOESNT_FIT
        refused = command_rights(members, frozen, c)
        if refused:
            return refused
        key = members[c["signer"]]["auth_key"]
        good = key["alg"] == "p256" and verify(key["alg"], b64u_decode(key["pub"]), signature, raw)
        fits = good and (c["account"], c["host_id"], c["channel_id"]) == (account, *host)
        return None if fits else DOESNT_FIT

    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "commands"), "name, kind, requires")
    with report.case(file, "statements") as case:
        for c in data["statements"]:
            raw = unhex(c["statement"])
            case.equal(raw, command_statement(c["fields"]), f"{c['name']}: its bytes")
            case.equal(command_read(raw), (c["fields"], None), f"{c['name']}: read")
            principal = {"kind": "native", "device_id": c["fields"]["signer"]}
            case.equal(judged(c["fields"], raw, unhex(c["signature"]), principal, own, False), None, f"{c['name']}: verified")
        case.equal({c["fields"]["kind"] for c in data["statements"]}, {"on", "run", "chat"}, "every kind")
    with report.case(file, "parse_refused") as case:
        for c in data["parse_refused"]:
            case.equal(command_read(unhex(c["statement"])), (None, c["why"]), c["name"])
        case.equal(len({c["why"] for c in data["parse_refused"]}), 27, "every reason of the reader")
    with report.case(file, "texts") as case:
        for c in data["texts"]:
            case.equal(COMMAND_PROBLEMS.get(command_text_breaks(c["text"])), c["problem"], c["name"])
        case.equal({c["problem"] for c in data["texts"]}, {None, *COMMAND_PROBLEMS.values()}, "every problem, and none")
    with report.case(file, "chat_texts") as case:
        for c in data["chat_texts"]:
            case.equal(is_chat_command_text(c["text"]), c["chat"], c["name"])
        before = {t[0] for t in (c["text"] for c in data["chat_texts"] if c["chat"]) if t[0] != "!"}
        for what, some in {
            "white space": WHITE_SPACE,
            "a format character": [c for c in before if unicodedata.category(c) == "Cf"],
            "a variation selector": [c for c in before if in_ranges(c, VARIATION_SELECTORS)],
            "another that shows nothing": [c for c in before if in_ranges(c, OTHER_DEFAULT_IGNORABLE)],
            "U+2800": "\u2800",
        }.items():
            case.check(before & set(some), f"{what} before the !")
        case.equal({c["chat"] for c in data["chat_texts"]}, {True, False}, "a ! command, and none")
    with report.case(file, "requests_refused") as case:
        for c in data["requests_refused"]:
            fields, why = command_read(command_statement(c["fields"]))
            if why:
                refused = ("invalid_request", why)
            else:
                refused = DOESNT_FIT if fields["account"] != account else command_rights(members, c["frozen"], fields)
            if refused is None and members[fields["signer"]]["auth_key"]["alg"] != "p256":
                refused = ("forbidden", "the signer's auth_key isn't P-256")
            case.equal(refused, (c["code"], c["detail"]), c["name"])
    with report.case(file, "verify_refused") as case:
        for c in data["verify_refused"]:
            raw = unhex(c["statement"])
            fields, why = command_read(raw)
            host = (c["host_id"], c["channel_id"])
            refused = ("invalid_request", why) if why else judged(fields, raw, unhex(c["signature"]), c["principal"], host, c["frozen"])
            case.equal(refused, (c["code"], c["detail"]), c["name"])
        details = {c["detail"] for c in data["verify_refused"] if c["code"] == "forbidden"}
        case.equal(details, {"needs control", "needs manage", DOESNT_FIT[1]}, "each refusal but the reader's")
    with report.case(file, "chat_submits") as case:
        broken = set()
        for c in data["chat_submits"]:
            raw = unhex(c["statement"])
            fields, why = command_read(raw)
            refused = ("invalid_request", why) if why else judged(fields, raw, unhex(c["signature"]), c["principal"], (c["host_id"], c["channel_id"]), c["frozen"])
            if refused is None:
                named = dict(c["submit"], run_id=c["submit"]["request_id"], kind="chat")
                off = {field for field in ("kind", "run_id", "session_id", "process_gen", "text") if named[field] != fields[field]}
                broken |= off
                refused = DOESNT_FIT if off else (None, None)
            case.equal(refused, (c["code"], c["detail"]), c["name"])
        case.equal(broken, {"kind", "run_id", "session_id", "process_gen", "text"}, "each thing the submit says")
        case.check(any(c["code"] is None for c in data["chat_submits"]), "one that is taken")
    with report.case(file, "ages") as case:
        for c in data["ages"]:
            refused = (None, None)
            if c["elapsed_ms"] - c["age_ms"] > 300_000:
                refused = ("stale_target", "confirmed too long ago")
            elif c["age_ms"] - c["elapsed_ms"] > 30_000:
                refused = ("stale_target", "its time doesn't fit")
            case.equal(refused, (c["code"], c["detail"]), c["name"])
        case.equal(len({c["detail"] for c in data["ages"]}), 3, "taken, too late and too early")
    with report.case(file, "not_strict") as case:
        for c in data["not_strict"]:
            numbers = [int(n) for n in re.findall(r"(?<=: )[0-9]+(?=[,}])", c["message_json"])]
            case.equal([n for n in numbers if not safe_int(n)] != [], True, f"{c['name']}: a number above 2^53-1")
        case.equal({c["sender"] for c in data["not_strict"]}, {"app", "host"}, "both ways")
    for group in ("requests", "requests_malformed", "read", "refused"):
        with report.case(file, group) as case:
            for c in data[group]:
                case.equal(command_message_breaks(c["message"]), c.get("why"), f"{c['name']}: {'refused' if 'why' in c else 'read'}")
            ops = {c["message"]["data"]["op"] for c in data[group]}
            sent = {"commands_set", "command_open", "command_run", "command_stop", "command_read"}
            case.equal(ops, sent if group.startswith("requests") else set(COMMAND_KEYS) - sent, "every message")
            case.equal({"why" in c for c in data[group]}, {group in ("requests_malformed", "refused")}, "read or refused")


# ---------------------------------------------------- session/identity-v1

MAX_DISPLAY_NAME_CHARS = 64
# A refused character's code by its General Category.
DISPLAY_NAME_REFUSED = {"Cc": "control", "Cf": "format", "Zl": "separator", "Zp": "separator", "Co": "private_use"}
DISPLAY_NAME_CODES = ("blank", "control", "format", "separator", "private_use", "too_long")


def display_name_joiner(c):
    """The format characters a display name may hold where they belong (the
    owner's rulings, 2026-12-17): ZWNJ, ZWJ and the tag characters
    U+E0020-U+E007F."""
    return c in ("\u200c", "\u200d") or "\U000e0020" <= c <= "\U000e007f"


def atem_id_ok(text):
    """An atem_id (designs/atem-identity.md): 1-128 bytes of [A-Za-z0-9-],
    the device list's id rule in the relay room's charset, ASCII only."""
    return isinstance(text, str) and re.fullmatch(r"[A-Za-z0-9-]{1,128}", text, re.ASCII) is not None


def in_ranges(c, ranges):
    return any(a <= ord(c) <= b for a, b in ranges)


# Variation selectors, and Other_Default_Ignorable_Code_Point (PropList),
# written here as the rule lists them.
VARIATION_SELECTORS = ((0x180B, 0x180D), (0x180F, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
OTHER_DEFAULT_IGNORABLE = (
    (0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x2065, 0x2065), (0x3164, 0x3164),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0xE0000, 0xE0000), (0xE0002, 0xE001F),
    (0xE0080, 0xE00FF), (0xE01F0, 0xE0FFF),
)


def display_name_blank_like(c):
    """Shows as nothing: White_Space, Cf, a variation selector, another
    default-ignorable, U+2800."""
    return (
        c in WHITE_SPACE or unicodedata.category(c) == "Cf" or in_ranges(c, VARIATION_SELECTORS)
        or in_ranges(c, OTHER_DEFAULT_IGNORABLE) or c == "\u2800"
    )


def display_name_attached(c):
    """A combining mark (Mn, Me) or a variation selector."""
    return in_ranges(c, VARIATION_SELECTORS) or unicodedata.category(c) in ("Mn", "Me")


def display_name_visible(c):
    return not display_name_blank_like(c) and not display_name_attached(c)


def display_name_tags(name):
    """Positions inside a flag tag sequence: U+1F3F4, one or more of
    U+E0020-U+E007E, then U+E007F."""
    tags = [False] * len(name)
    for i, c in enumerate(name):
        if c != "\U0001f3f4":
            continue
        j = i + 1
        while j < len(name) and "\U000e0020" <= name[j] <= "\U000e007e":
            j += 1
        if j > i + 1 and j < len(name) and name[j] == "\U000e007f":
            for k in range(i + 1, j + 1):
                tags[k] = True
    return tags


def display_name_joiner_in_place(name, tags, i):
    if name[i] in ("\u200c", "\u200d"):
        before = next((c for c in reversed(name[:i]) if not display_name_attached(c)), None)
        after = name[i + 1] if i + 1 < len(name) else None
        return before is not None and display_name_visible(before) and after is not None and display_name_visible(after)
    return tags[i]


def display_name_new(text):
    """A display name by its rule: NFC, White_Space trimmed at both ends,
    then blank (nothing left, or every character blank-like), the first
    Cc/Cf/Zl/Zp/Co character (a joiner where it belongs excepted), or more
    than 64 scalar values refused. Returns (name, None, None) or (None,
    code, at)."""
    name = unicodedata.normalize("NFC", text)
    start, end = 0, len(name)
    while start < end and name[start] in WHITE_SPACE:
        start += 1
    while end > start and name[end - 1] in WHITE_SPACE:
        end -= 1
    name = name[start:end]
    if all(display_name_blank_like(c) for c in name):
        return None, "blank", None
    tags = display_name_tags(name)
    for i, c in enumerate(name):
        code = DISPLAY_NAME_REFUSED.get(unicodedata.category(c))
        if code == "format" and display_name_joiner(c) and display_name_joiner_in_place(name, tags, i):
            continue
        if code is not None:
            return None, code, f"U+{ord(c):04X}"
    if len(name) > MAX_DISPLAY_NAME_CHARS:
        return None, "too_long", None
    return name, None, None


def display_name_read(value):
    """A display name as it travels: a string that is exactly its own
    display name; else None."""
    if not isinstance(value, str) or has_lone_surrogate(value):
        return None
    name, _, _ = display_name_new(value)
    return value if name == value else None


def check_identity(file, data, report):
    """session/identity-v1: each atem_id's verdict and each display name's
    reading (the name, or the refusal's code and character, and whether the
    input travels as it is), derived here, and what the cases cover."""
    with report.case(file, "file") as case:
        case.equal((data.get("name"), data.get("kind"), data.get("requires")), (file, "vectors", "identity"), "name, kind, requires")
        case.equal((data.get("unicode_version"), data.get("max_display_name_chars")), ("18.0.0", MAX_DISPLAY_NAME_CHARS), "Unicode version, bound")
    with report.case(file, "atem_id") as case:
        for c in data["atem_id"]:
            case.equal(atem_id_ok(c["id"]), c["valid"], f"{c['name']}: {'valid' if c['valid'] else 'refused'}")
        case.check(any(c["valid"] for c in data["atem_id"]) and any(not c["valid"] for c in data["atem_id"]), "valid and refused ids")
        case.check(any(not c["valid"] and not c["id"].isascii() for c in data["atem_id"]), "a non-ASCII id refused")
    with report.case(file, f"display_name (this checker's Unicode data: {unicodedata.unidata_version})") as case:
        cases = data["display_name"]
        # The vectors hold only characters this checker's (older) data
        # assigns, or reserved default-ignorables, so its verdicts are the
        # 18.0.0 rule's.
        unassigned = sorted({f"U+{ord(c):04X}" for c_ in cases for c in c_["input"]
                             if unicodedata.category(c) == "Cn" and not in_ranges(c, OTHER_DEFAULT_IGNORABLE)})
        case.equal(unassigned, [], "every character assigned in this checker's Unicode data")
        for c in cases:
            name, code, at = display_name_new(c["input"])
            case.equal(name, c.get("display_name"), f"{c['name']}: name")
            case.equal(code, c.get("refused"), f"{c['name']}: refusal")
            case.equal(at, c.get("at"), f"{c['name']}: character")
            case.equal(display_name_read(c["input"]) is not None, c["wire"], f"{c['name']}: as it travels")
        for code in DISPLAY_NAME_CODES:
            case.check(any(c.get("refused") == code for c in cases), f"a {code} refusal")
        case.check(any("display_name" in c and not c["wire"] for c in cases), "a name read after NFC or trimming")
        case.check(any(c["wire"] and not c["input"].isascii() for c in cases), "a name in another script, as it travels")
        for joiner, what in (("\u200d", "an emoji ZWJ sequence"), ("\u200c", "a ZWNJ"), ("\U000e007f", "a tag sequence")):
            case.check(any(c["wire"] and joiner in c["input"] for c in cases), f"{what}, as it travels")
            case.check(any(c.get("at") == f"U+{ord(joiner):04X}" for c in cases), f"{what}: a joiner out of place refused")
        case.check(sum(c.get("refused") == "blank" and c["input"].strip() != "" for c in cases) >= 8, "invisible-only names blank")
        for bidi in ("\u061c", "\u200e", "\u200f", "\u202a", "\u202e", "\u2066", "\u2069", "\u200b", "\u2060", "\ufeff"):
            case.check(any(c.get("at") == f"U+{ord(bidi):04X}" for c in cases), f"U+{ord(bidi):04X} refused")


# ------------------------------------------------ r9-vectors-held-tail


class HeldModel:
    """R9.5's standing on one verifier, enough for r9-vectors-held-tail
    (#234 item 2): members (key, roles, kind, standing), the current
    recovery key and a `kit: "lost"` replacement's pending key, recovery
    records, hosts. `check` judges the next entry as the shared core's
    `check_next` does for the actions these vectors use (valid, deferred on
    a pending record, or invalid with the reason), `apply` appends it."""

    def __init__(self, account_id, genesis_hash, genesis):
        member = genesis["body"]["member"]
        self.account_id, self.genesis_hash = account_id, genesis_hash
        self.members = {member["device_id"]: self._member(member, "active")}
        self.recovery = genesis["body"]["recovery_key"]
        self.pending_keys = {}  # record hash -> the key it would make current
        self.records = {}  # pending-type entry hash -> {state, reason, signer, subject}
        self.hosts = {}  # host_id -> (host_trust_gen, host_key)
        self.head = (1, entry_hash_of(genesis))

    @staticmethod
    def _member(member, status):
        return {"key": member["auth_key"], "roles": set(member["roles"]), "native": member["kind"] == "native", "status": status}

    def copy(self):
        other = HeldModel.__new__(HeldModel)
        other.account_id, other.genesis_hash = self.account_id, self.genesis_hash
        other.members = {k: dict(v, roles=set(v["roles"])) for k, v in self.members.items()}
        other.recovery = self.recovery
        other.pending_keys = dict(self.pending_keys)
        other.records = {k: dict(v) for k, v in self.records.items()}
        other.hosts = dict(self.hosts)
        other.head = self.head
        return other

    def manager(self, device):
        m = self.members.get(device)
        return m is not None and m["native"] and "manage" in m["roles"] and m["status"] == "active"

    def check(self, entry):
        body, wire = entry["body"], entry
        if body["seq"] != self.head[0] + 1 or body["prev_hash"] != self.head[1]:
            return ("invalid", "wrong_seq_or_prev_hash")
        signing_input = enc(["atem-membership-entry-v1", jcs(body)])
        sig = b64u_decode(wire["sig"])
        deferred = None
        if body["signer"] == "recovery":
            if not verify(self.recovery["alg"], b64u_decode(self.recovery["pub"]), sig, signing_input):
                on = next(
                    (h for h, key in self.pending_keys.items() if verify(key["alg"], b64u_decode(key["pub"]), sig, signing_input)),
                    None,
                )
                if on is None:
                    return ("invalid", "bad_signature")
                deferred = on
        else:
            signer = self.members.get(body["signer"])
            if signer is None or not signer["native"] or "manage" not in signer["roles"]:
                return ("invalid", "signer_not_manager")
            if signer["status"] == "pending":
                deferred = signer["record"]
            elif signer["status"] != "active":
                return ("invalid", "signer_not_manager")
            if not verify(signer["key"]["alg"], b64u_decode(signer["key"]["pub"]), sig, signing_input):
                return ("invalid", "bad_signature")
        action = body["action"]
        if action in ("add", "recovery_add"):
            if body["member"]["device_id"] in self.members:
                return ("invalid", "device_id_reused")
        elif action in ("remove", "set_roles"):
            target = self.members.get(body["device_id"])
            if target is None or target["status"] in ("removed", "cancelled"):
                return ("invalid", "not_a_member")
            if target["status"] == "pending" and deferred is None:
                deferred = target["record"]
        elif action in ("recovery_approve", "recovery_veto"):
            record = self.records.get(body["target"])
            if record is None:
                return ("invalid", "not_a_recovery_entry")
            if action == "recovery_approve" and record["signer"] == body["signer"]:
                return ("invalid", "self_approval")
        elif action == "host_enc_key":
            host = self.hosts.get(body["host_id"])
            if host is None or host[0] != body["host_trust_gen"]:
                return ("invalid", "not_a_host")
            enc_input = enc(
                ["atem-host-enc-key-v1", self.account_id, unhex(self.genesis_hash), body["host_id"],
                 u64(body["host_trust_gen"]), b64u_decode(body["enc_key"]["pub"])]
            )
            if not verify("ed25519", b64u_decode(host[1]["pub"]), b64u_decode(body["enc_sig"]), enc_input):
                return ("invalid", "bad_enc_sig")
        elif action not in ("add_host", "set_recovery_key"):
            return ("invalid", f"not modelled: {action}")
        return ("deferred", deferred) if deferred else ("valid",)

    def decide(self, on, state, reason):
        record = self.records[on]
        record["state"], record["reason"] = state, reason
        if record["subject"] is not None:
            self.members[record["subject"]]["status"] = state  # "active" or "cancelled"
        elif state == "active":  # a kit replacement taking effect
            self.recovery = self.pending_keys[on]
        self.pending_keys.pop(on, None)

    def apply(self, entry):
        body = entry["body"]
        h = entry_hash_of(entry)
        action = body["action"]
        if action == "add":
            self.members[body["member"]["device_id"]] = self._member(body["member"], "active")
        elif action == "recovery_add":
            member = self._member(body["member"], "pending")
            member["record"] = h
            self.members[body["member"]["device_id"]] = member
            self.records[h] = {"state": "pending", "reason": None, "signer": body["signer"], "subject": body["member"]["device_id"]}
        elif action == "remove":
            self.members[body["device_id"]]["status"] = "removed"
        elif action == "set_roles":
            self.members[body["device_id"]]["roles"] = set(body["roles"])
        elif action == "add_host":
            self.hosts[body["host"]["host_id"]] = (body["host"]["host_trust_gen"], body["host"]["host_key"])
        elif action == "set_recovery_key" and body["kit"] == "lost":
            self.pending_keys[h] = body["recovery_key"]
            self.records[h] = {"state": "pending", "reason": None, "signer": body["signer"], "subject": None}
        elif action in ("recovery_approve", "recovery_veto"):
            record = self.records[body["target"]]
            if record["state"] == "pending":
                state, reason = ("active", "approved") if action == "recovery_approve" else ("cancelled", "vetoed")
                self.decide(body["target"], state, reason)
        self.head = (body["seq"], h)


def entry_hash_of(wire):
    return sha256(enc(["atem-membership-hash-v1", jcs(wire["body"])])).hex()


def held_decision(base, on, entry):
    """What `entry` decides of the pending recovery `on` on the base list: a
    decision of it by a native manager in effect there (the subject, pending,
    and a manager the held entries add are not)."""
    body = entry["body"]
    if body["action"] not in ("recovery_approve", "recovery_veto") or body["target"] != on:
        return None
    if not base.manager(body["signer"]):
        return None
    return "active" if body["action"] == "recovery_approve" else "cancelled"


def check_held_model(base, on, tail):
    """Membership::check_held, derived: ("held", decision, preview) or
    ("refused", code, index, detail)."""
    record = base.records.get(on)
    if record is None or record["state"] != "pending":
        return ("refused", "not_pending", None, None)
    if record["subject"] is None:
        return ("refused", "not_a_recovery", None, None)
    if not tail:
        return ("refused", "not_deferred", None, None)
    first = base.check(tail[0])
    if first[0] == "valid":
        return ("refused", "not_deferred", None, None)
    if first[0] == "invalid":
        return ("refused", "invalid", 0, first[1])
    if first[1] != on:
        return ("refused", "deferred_again", 0, first[1])
    preview = base.copy()
    preview.decide(on, "active", "approved")
    decision = None
    for index, entry in enumerate(tail):
        verdict = preview.check(entry)
        if verdict[0] == "deferred":
            return ("refused", "deferred_again", index, verdict[1])
        if verdict[0] == "invalid":
            return ("refused", "invalid", index, verdict[1])
        if decision is None:
            state = held_decision(base, on, entry)
            decision = (index, state) if state else None
        preview.apply(entry)
    return ("held", decision, preview)


def hello_refusal_next_step(message):
    """What a client does after a host refused its hello with `message`, a
    session `error` as sent (session-v1 R9.11; R9.5 "A host paired during
    the recovery", #234 item 2; designs/groups.md §8): read as a client's
    reader reads it (`op` `error`, `code` a string, the optional fields well
    typed, `entry_hash` 64 lowercase hex, `unknown_action` an object with a
    `seq` of 1 to 2^53 - 1 and a well-formed action name, its other members
    ignored), else None; then `busy` with `unknown_action` is a host whose
    list is held there (`host_needs_update`), whatever else it carries; with
    both `entry_hash` and `effective_at` a host waiting for the account's
    recovery (`host_waits_for_recovery`); a plain `busy` otherwise;
    `recovery_pending` with both is this device's own wait, else stop;
    `membership_invalid` with `need_before` and `membership_incomplete`
    reconnect; anything else stops."""
    if not isinstance(message, dict) or message.get("type") != "session":
        return None
    data = message.get("data")
    if not isinstance(data, dict) or data.get("op") != "error" or not isinstance(data.get("code"), str):
        return None
    u64 = lambda v: isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**64
    for key in ("id", "re", "detail"):
        if key in data and not isinstance(data[key], str):
            return None
    for key in ("revision", "index", "need_before", "effective_at"):
        if key in data and not u64(data[key]):
            return None
    if "entry_hash" in data and not (isinstance(data["entry_hash"], str) and re.fullmatch(HEX64, data["entry_hash"])):
        return None
    unknown = data.get("unknown_action")
    if "unknown_action" in data:
        if not isinstance(unknown, dict) or not u64(unknown.get("seq")) or not 1 <= unknown["seq"] <= 2**53 - 1:
            return None
        if not isinstance(unknown.get("action"), str) or re.fullmatch(VERIFIER_ACTION, unknown["action"]) is None:
            return None
    code, entry_hash, effective_at = data["code"], data.get("entry_hash"), data.get("effective_at")
    if code == "busy":
        if unknown is not None:
            return {"type": "host_needs_update", "seq": unknown["seq"], "action": unknown["action"]}
        if entry_hash is not None and effective_at is not None:
            return {"type": "host_waits_for_recovery", "entry_hash": entry_hash, "effective_at": effective_at}
        return {"type": "retry_later"}
    if code == "recovery_pending":
        if entry_hash is not None and effective_at is not None:
            return {"type": "wait_for_recovery", "entry_hash": entry_hash, "effective_at": effective_at}
        return {"type": "stop"}
    if code == "membership_invalid" and data.get("need_before") is not None:
        return {"type": "reconnect", "need_before": data["need_before"]}
    if code == "membership_incomplete":
        return {"type": "reconnect", "need_before": None}
    return {"type": "stop"}


def check_held_tail(file, data, report, context):
    log = context["membership_log"]
    account_id, genesis_hash = log["account_id"], log["genesis_hash"]
    by_label = {v["label"]: v["entry"] for v in log["log"] + log["others"]}
    own = {}
    for vector in data["entries"]:
        with report.case(file, vector["label"]) as case:
            case.check(vector["label"] not in by_label and vector["label"] not in own, "a label of its own")
            wire = vector["entry"]
            body = wire["body"]
            case.equal((body["account_id"], body["genesis_hash"]), (account_id, genesis_hash), "log L's account and genesis")
            # A forged twin (another signature on the same body) has the
            # same entry_hash: any of them is the predecessor.
            prev = [label for label, w in list(by_label.items()) + list(own.items()) if entry_hash_of(w) == body["prev_hash"]]
            case.check(bool(prev), f"prev_hash names an entry ({prev[0] if prev else None})")
            if prev:
                prior = by_label.get(prev[0]) or own[prev[0]]
                case.equal(body["seq"], prior["body"]["seq"] + 1, f"seq after {prev[0]}")
            case.check(len(jcs(body).encode()) <= MAX_BODY_BYTES, "body within 4096 bytes")
            own[vector["label"]] = wire
    entries = dict(by_label, **own)

    def replay(labels):
        model = HeldModel(account_id, genesis_hash, entries[labels[0]])
        for index, label in enumerate(labels[1:], start=1):
            verdict = model.check(entries[label])
            if verdict[0] != "valid":
                return model, index, verdict
            model.apply(entries[label])
        return model, None, None

    for vector in data["chains"]:
        with report.case(file, vector["case"]) as case:
            labels = vector["chain"]
            base, index, verdict = replay(labels)
            case.check(verdict is not None and verdict[0] == "deferred", f"the chain stops at a deferred entry ({verdict})")
            if verdict is None or verdict[0] != "deferred":
                continue
            case.equal(index, vector["stop"]["index"], "stop index")
            case.equal(verdict[1], entry_hash_of(entries[vector["stop"]["on"]]), "deferred on")
            got = check_held_model(base, verdict[1], [entries[l] for l in labels[index:]])
            want = vector["held"]
            if want["result"] == "held":
                case.equal(got[0], "held", "held")
                if got[0] == "held":
                    decision = want["decision"]
                    case.equal(got[1], (decision["index"], decision["state"]) if decision else None, "decision")
                    case.equal(got[2].head[1], entry_hash_of(entries[want["preview_head"]]), "preview head")
            else:
                case.equal(got[:2], ("refused", want["refusal"]), "refused")
                if "index" in want:
                    case.equal(got[2], want["index"], "refused at")
                if "reason" in want:
                    case.equal(got[3], want["reason"], "reason")
                if "on" in want:
                    case.equal(got[3], entry_hash_of(entries[want["on"]]), "deferred again on")

    for vector in data["refusals"]:
        with report.case(file, vector["case"]) as case:
            base, index, verdict = replay(vector["base"])
            case.check(verdict is None, "a clean base")
            got = check_held_model(base, entry_hash_of(entries[vector["on"]]), [entries[l] for l in vector["tail"]])
            case.equal(got[:2], ("refused", vector["refusal"]), "refused")

    base_labels = ["E1", "E2", "E3", "E4", "E5", "E6", "R7"]
    on = entry_hash_of(entries["R7"])
    for vector in data["carriages"]:
        with report.case(file, vector["case"]) as case:
            base, _, verdict = replay(base_labels)
            case.check(verdict is None, "a clean base")
            carried = [entries[l] for l in vector["carry"]]
            stop = None
            for index, entry in enumerate(carried):
                verdict = base.check(entry)
                if verdict[0] != "valid":
                    stop = (index, verdict)
                    break
                base.apply(entry)
            model = base
            if stop is not None and stop[1] == ("deferred", on):
                at = next((i for i, e in enumerate(carried[stop[0]:]) if held_decision(base, on, e)), None)
                if at is not None:
                    held = check_held_model(base, on, carried[stop[0] : stop[0] + at + 1])
                    if held[0] == "held" and held[1] is not None:
                        model = base.copy()
                        model.decide(on, held[1][1], "approved" if held[1][1] == "active" else "vetoed")
                        start, stop = stop[0], None
                        for index, entry in enumerate(carried[start:], start=start):
                            verdict = model.check(entry)
                            if verdict[0] != "valid":
                                stop = (index, verdict)
                                break
                            model.apply(entry)
            case.equal(model.head[1], entry_hash_of(entries[vector["head"]]), "head")
            record = model.records[on]
            case.equal(record["state"], vector["recovery"]["state"], "the recovery's state")
            if "reason" in vector["recovery"]:
                case.equal(record["reason"], vector["recovery"]["reason"], "decided")
            want = vector["stop"]
            if want is None:
                case.equal(stop, None, "no stop")
            elif want["kind"] == "deferred":
                case.equal(stop, (want["index"], ("deferred", entry_hash_of(entries[want["on"]]))), "stop")
            else:
                case.equal(stop, (want["index"], ("invalid", want["reason"])), "stop")

    r7 = entry_hash_of(entries["R7"])
    with report.case(file, "hello refusals") as case:
        refusals = data["hello_refusals"]
        steps = [hello_refusal_next_step(v["error"]) for v in refusals]
        waits = [step for step in steps if (step or {}).get("type") == "host_waits_for_recovery"]
        case.check(bool(waits), "a host waiting for the account's recovery")
        case.check(all(step["entry_hash"] == r7 for step in waits), "the recovery it waits for is R7")
        case.check(any(step is None for step in steps), "a refusal the client doesn't read")
        for kind in ("host_needs_update", "retry_later", "wait_for_recovery", "reconnect", "stop"):
            case.check(any((step or {}).get("type") == kind for step in steps), f"a {kind}")
        for v, step in zip(refusals, steps):
            case.equal(step, v["next"], v["case"])


# ---------------------------------------------------------------------- main

# In order: a checker may use what an earlier one recorded in `context`.
CHECKERS = [
    ("r9-vectors-keys", check_keys),
    ("r9-vectors-membership-log", check_membership_log),
    ("r9-vectors-required-verifier", check_required_verifier),
    ("r9-vectors-held-tail", check_held_tail),
    ("r9-vectors-host-route", check_host_route),
    ("r9-vectors-host-work-control", check_host_work_control),
    ("r9-vectors-push-hint", check_push_hint),
    ("r9-vectors-delegated-wire", check_delegated_wire),
    ("r9-vectors-host-envelope", check_host_envelope),
    ("r9-vectors-native-envelope", check_native_envelope),
    ("r9-vectors-station-calls", check_station_calls),
    ("r9-vectors-mailbox-calls", check_mailbox_calls),
    ("r9-vectors-verifier-report", check_verifier_report),
    ("r9-vectors-signer-report", check_signer_report),
    ("r9-vectors-station-binding", check_station_binding),
    ("r9-vectors-resigned-copy", check_resigned_copy),
]


def main(argv):
    if len(argv) != 2:
        print(f"usage: {argv[0]} <designs/protocol/fixtures>", file=sys.stderr)
        return 2
    fixtures = Path(argv[1])
    report = Report()
    context = {"fixtures": fixtures}
    # The kit tags need the log's genesis: read it first.
    log = load_strict(fixtures / "r9-vectors-membership-log.json")
    context["genesis_hash"] = unhex(log["genesis_hash"])
    for name, checker in CHECKERS:
        path = fixtures / f"{name}.json"
        with report.case(name, "file") as case:
            data = load_strict(path)
            case.equal((data.get("name"), data.get("kind"), data.get("requires")), (name, "vectors", "r9"), "name, kind, requires")
        checker(name, data, report, context)
    for path in sorted(fixtures.glob("r9-control-ack-*.json")):
        name = path.stem
        with report.case(name, "file") as case:
            data = load_strict(path)
            case.equal(
                (data.get("name"), data.get("kind"), data.get("requires"), data.get("side")),
                (name, "scenario", "r9", "relay"),
                "name, kind, requires, side",
            )
        check_control_ack(name, data, report, context)
    requests = "host-work/requests-v1"
    requests_data = load_strict(fixtures / f"{requests}.json")
    check_host_work_task_requests(requests, requests_data, report)
    check_host_work_rollback_refusals(requests, requests_data, report)
    check_host_work_workspaces(requests, requests_data, report)
    check_host_work_agent_options(requests, requests_data, report)
    check_host_work_gates(requests, requests_data, report)
    check_host_work_launch_digests(requests, requests_data, report)
    check_session_groups(requests, requests_data, report)
    items = "host-work/items-v1"
    check_items(items, load_strict(fixtures / f"{items}.json"), report)
    schedules = "host-work/schedules-v1"
    check_schedules(schedules, load_strict(fixtures / f"{schedules}.json"), report)
    descriptors = "session/descriptors-v1"
    check_session_descriptors(descriptors, load_strict(fixtures / f"{descriptors}.json"), report)
    submits = "session/submit-v1"
    check_session_submit(submits, load_strict(fixtures / f"{submits}.json"), report)
    files = "session/files-v1"
    check_session_files(files, load_strict(fixtures / f"{files}.json"), report)
    approvals = "session/approvals-v1"
    check_session_approvals(approvals, load_strict(fixtures / f"{approvals}.json"), report)
    loads = "session/load-v1"
    check_session_load(loads, load_strict(fixtures / f"{loads}.json"), report)
    commands = "session/commands-v1"
    check_session_commands(commands, load_strict(fixtures / f"{commands}.json"), report, fixtures)
    identity = "session/identity-v1"
    check_identity(identity, load_strict(fixtures / f"{identity}.json"), report)
    keys_v1 = "keys/keys-v1"
    check_key_ops(keys_v1, load_strict(fixtures / f"{keys_v1}.json"), report, context)
    print(f"{report.cases} cases, {report.failures} failed")
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
