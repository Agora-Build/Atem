#!/usr/bin/env python3
"""Generates, or checks, the vectors of the owner's commands.

The contract is designs/protocol/atem-session-v1.md R9.19:

  atem-command-v1 = enc(["atem-command-v1", account, signer, host_id,
                         channel_id, u64(age_ms), kind, session_id,
                         process_gen, run_id, text])

signed by the signer's P-256 `auth_key` over its exact bytes, and the messages of
the feature `host.commands`. This script writes them down a second time, from
that text, with Python's standard library and the `cryptography` package only,
and no code of this repository:

- `enc`: a 4-byte big-endian length before every field, label first;
- P-256 ECDSA with SHA-256: the nonce of RFC 6979 §3.2 written here, the
  signature as 64-byte r||s with low S (what atem requires); Ed25519, which a
  host refuses;
- the characters a text can't have, from Python's `unicodedata` and Unicode's
  lists of variation selectors and other default-ignorable characters.

The device list is the credentials vectors' (credentials/device-list-v1.json)
and its members' keys are credentials-v1.json's `inputs.device_list`, both
beside the directory of the file this script writes. Before it writes
anything it reproduces a known answer the Rust code computed: the signature
of the credentials vectors' directory by `mgr-1`.

Every expectation is derived, not hand-typed: a strict reader of the
statement, the host's verifier, its check of a `!` command against the submit
it came with, the app's builder, and a strict reader of each message, each
refusing in its fixed order. A case is refused unless its
outcome is the one it was built for.

Usage:
  python3 -I scripts/gen-command-vectors.py OUT.json          # write
  python3 -I scripts/gen-command-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/session/commands-v1.json.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import sys
import unicodedata

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# ------------------------------------------------------------ primitives


def enc(fields):
    out = bytearray()
    for field in fields:
        if isinstance(field, str):
            field = field.encode("utf-8")
        out += len(field).to_bytes(4, "big") + field
    return bytes(out)


def sha256(data):
    return hashlib.sha256(data).digest()


def hmac256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(data):
    return base64.b64encode(data).decode("ascii")


# P-256 ECDSA, RFC 6979 nonce (SHA-256; qlen = hlen = 256, so bits2int is a
# plain big-endian integer), low S. k*G comes from the package: the public
# key of the scalar k.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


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


def high_s(signature):
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_N - s).to_bytes(32, "big")


def verify(alg, public, signature, message):
    """A signature of 64 bytes, for P-256 with low S."""
    if len(signature) != 64:
        return False
    try:
        if alg == "ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not 0 < s <= P256_N // 2:
            return False
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def public_of(alg, secret):
    if alg == "ed25519":
        key = ed25519.Ed25519PrivateKey.from_private_bytes(secret).public_key()
        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1()).public_key()
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


# ------------------------------------------------------- the statement

LABEL = "atem-command-v1"
FIELDS = ["account", "signer", "host_id", "channel_id", "age_ms", "kind", "session_id", "process_gen", "run_id", "text"]
MAX_STATEMENT_BYTES = 32 * 1024
MAX_TEXT_BYTES = 16 * 1024
MAX_SAFE_INTEGER = 2**53 - 1
MAX_DELAY_MS = 5 * 60 * 1000
MAX_AHEAD_MS = 30 * 1000
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
SESSION_RE = re.compile(r"ses-[a-z2-7]{12}")
CHANNEL_RE = re.compile(r"[0-9a-f]{32}")
UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
# Variation selectors, and Unicode's Other_Default_Ignorable_Code_Point.
SELECTORS = [(0x180B, 0x180D), (0x180F, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF)]
IGNORABLE = [
    *[(0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x2065, 0x2065), (0x3164, 0x3164), (0xFFA0, 0xFFA0)],
    *[(0xFFF0, 0xFFF8), (0xE0000, 0xE0000), (0xE0002, 0xE001F), (0xE0080, 0xE00FF), (0xE01F0, 0xE0FFF)],
]
# Characters whose glyph is empty, the noncharacters among them.
EMPTY_GLYPHS = [
    *[(ord(c), ord(c)) for c in "\U0001d159\U00013441\U00013442\U00016fe4\ufffc"],
    (0xFDD0, 0xFDEF),
    *[(plane << 16 | 0xFFFE, plane << 16 | 0xFFFF) for plane in range(17)],
]
# A line's last backslash (an odd number of them), blanks, the line's end.
BLANK_AFTER_BACKSLASH = re.compile(r"(?<!\\)(?:\\\\)*\\[ \t]+\n")
# The combining marks that only join two letters, and the Quran's pause marks.
JOINING_MARKS = "\u1039\u17d2\u2d7f\U0001107f"
PAUSE_MARKS = "\u06d6\u06d7\u06d8\u06d9\u06da\u06db\u06dc"


class Refused(Exception):
    """A refusal: its code and its detail."""

    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def invalid(why):
    return Refused("invalid_request", why)


def doesnt_fit():
    return Refused("forbidden", "the signature doesn't fit")


def raw_fields(fields):
    """The statement's fields as `enc` takes them: `age_ms` in 8 bytes."""
    return [fields[f].to_bytes(8, "big") if f == "age_ms" else fields[f] for f in FIELDS]


def encode(fields):
    return enc([LABEL] + raw_fields(fields))


def dec(data):
    fields, i = [], 0
    while i < len(data):
        n = int.from_bytes(data[i : i + 4], "big")
        if len(data) - i < 4 or len(data) - i - 4 < n:
            raise invalid("truncated")
        fields.append(data[i + 4 : i + 4 + n])
        i += 4 + n
    return fields


def text_of(field):
    try:
        return field.decode("utf-8")
    except UnicodeDecodeError:
        return None


def has_control(text):
    """A control character (U+0000-U+001F, U+007F-U+009F) other than line
    feed and tab."""
    return any((ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F) and c not in "\n\t" for c in text)


def within(c, ranges):
    return any(low <= ord(c) <= high for low, high in ranges)


def shows_nothing(c):
    """A format character, a line or paragraph separator, a variation
    selector, another default-ignorable character, U+2800."""
    listed = within(c, SELECTORS) or within(c, IGNORABLE) or c == "\u2800"
    return listed or unicodedata.category(c) in ("Cf", "Zl", "Zp")


def goes_with_the_one_before(c):
    return within(c, SELECTORS) or unicodedata.category(c) in ("Mn", "Me")


def is_seen(c):
    """A visible character a joiner or a selector may stand beside: none of
    ASCII's."""
    return ord(c) > 0x7F and not shows_nothing(c) and unicodedata.category(c) != "Zs" and not goes_with_the_one_before(c)


def is_mark(c):
    return unicodedata.category(c).startswith("M")


def stands_on_nothing(mark, before, after):
    """A combining mark at the start, or on an ASCII character that is no letter
    or digit; one that only joins, on any ASCII character. A pause mark may stand
    between two spaces."""
    if mark in PAUSE_MARKS and before.endswith(" ") and after.startswith(" "):
        return False
    base = next((b for b in reversed(before) if not is_mark(b)), "")
    return not base or base.isascii() and (mark in JOINING_MARKS or not base.isalnum())


def is_hidden(text, i):
    """The character at `i` shows as nothing, where no text needs it."""
    c, before, after = text[i], text[:i], text[i + 1 :]
    if within(c, EMPTY_GLYPHS) or is_mark(c) and stands_on_nothing(c, before, after):
        return True
    if not shows_nothing(c):
        return False
    if c in "\u200c\u200d":
        base = next((b for b in reversed(before) if not goes_with_the_one_before(b)), "")
        return not (base and is_seen(base) and after and is_seen(after[0]))
    if within(c, SELECTORS):
        return not (before and is_seen(before[-1]))
    # The tags of a flag: U+1F3F4, one or more of them, U+E007F.
    flags = re.finditer("\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f", text)
    return not any(flag.start() < i < flag.end() for flag in flags)


def check_text(text):
    if not text:
        raise invalid("text is empty")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise invalid("text is over 16 KiB")
    if has_control(text):
        raise invalid("text has a control character")
    if any(is_hidden(text, i) for i in range(len(text))):
        raise invalid("text has a hidden character")
    if any(c != " " and unicodedata.category(c) == "Zs" for c in text):
        raise invalid("text has a space other than the ordinary one")
    if BLANK_AFTER_BACKSLASH.search(text):
        raise invalid("text has a space after the \\ at a line's end")


def is_chat_command(text):
    """Whether a prompt is a `!` command: the first character of it that shows
    is `!`. White space shows nothing either."""
    blank = lambda c: c in "\t\n\v\f\r\x85" or unicodedata.category(c) == "Zs" or shows_nothing(c)
    return next((c for c in text if not blank(c)), "") == "!"


def check_chat_text(text):
    """A `!` command of the chat: a command's text first."""
    check_text(text)
    if text[0] != "!":
        raise invalid("a ! command starts with the !")
    if not text[1:].strip(" \t\n"):
        raise invalid("a ! command is empty")
    if "\n" in text:
        raise invalid("a command is one line")


def parse(statement):
    """The strict reader: the size, `enc`, the label, the eleven fields, then
    each field in the statement's order."""
    if len(statement) > MAX_STATEMENT_BYTES:
        raise invalid("a command statement is at most 32 KiB")
    f = dec(statement)
    if not f or f[0] != LABEL.encode():
        raise invalid("unexpected label")
    if len(f) != 11:
        raise invalid("a command statement has 11 fields")
    out = {name: text_of(field) for name, field in zip(FIELDS, f[1:])}

    def rule(name, ok, why):
        if out[name] is None or not ok(out[name]):
            raise invalid(why)

    rule("account", bool, "account is empty or not UTF-8")
    rule("signer", ID_RE.fullmatch, "signer is outside the id rule")
    rule("host_id", ID_RE.fullmatch, "host_id is outside the id rule")
    rule("channel_id", CHANNEL_RE.fullmatch, "channel_id isn't 32 lowercase hex characters")
    if len(f[5]) != 8:
        raise invalid("age_ms isn't 8 bytes")
    out["age_ms"] = int.from_bytes(f[5], "big")
    rule("age_ms", lambda n: n <= MAX_SAFE_INTEGER, "age_ms is above 2^53-1")
    rule("kind", lambda k: k in ("on", "run", "chat"), "kind isn't on, run or chat")
    if out["kind"] == "on":
        for name in ("session_id", "process_gen"):
            rule(name, lambda t: t == "", f"{name} isn't empty with on")
    else:
        rule("session_id", SESSION_RE.fullmatch, "session_id isn't a session id")
        rule("process_gen", UUID4_RE.fullmatch, "process_gen isn't a lowercase UUID v4")
    rule("run_id", UUID4_RE.fullmatch, "run_id isn't a lowercase UUID v4")
    if out["kind"] == "on":
        rule("text", lambda t: t == "", "text isn't empty with on")
        return out
    rule("text", lambda _: True, "text isn't UTF-8")
    (check_chat_text if out["kind"] == "chat" else check_text)(out["text"])
    return out


# ----------------------------------------------------- the device list


def list_model(fixture, frozen):
    """What the checks read of the device list, from its entries: the
    current members (kind, roles, key). Only the actions this list holds are
    modelled; another one stops the script."""
    members = {}
    for entry in fixture["entries"]:
        body = entry["body"]
        if body["action"] in ("genesis", "add"):
            m = body["member"]
            key = m["auth_key"]
            members[m["device_id"]] = {"kind": m["kind"], "roles": m["roles"], "alg": key["alg"], "pub": unb64u(key["pub"])}
        elif body["action"] == "remove":
            del members[body["device_id"]]
        elif body["action"] not in ("add_host", "remove_host"):
            raise SystemExit(f"the list model doesn't cover the action {body['action']}")
    return {"account": fixture["account_id"], "members": members, "frozen": frozen}


def device_key(lst, device_id, manage):
    m = lst["members"].get(device_id)
    if m is None or "control" not in m["roles"]:
        raise Refused("forbidden", "needs control")
    if manage and "manage" not in m["roles"]:
        raise Refused("forbidden", "needs manage")
    return m


def verify_command(lst, principal, host_id, channel_id, statement, signature):
    """The host's check, in the contract's order: the reader's rules; the
    list isn't frozen and the signer is this channel's device; its rights;
    the signature, by a P-256 key; the account, the host and the channel."""
    c = parse(statement)
    if lst["frozen"] or principal != {"kind": "native", "device_id": c["signer"]}:
        raise doesnt_fit()
    key = device_key(lst, c["signer"], c["kind"] == "on")
    if key["alg"] != "p256" or not verify(key["alg"], key["pub"], signature, statement):
        raise doesnt_fit()
    if (c["account"], c["host_id"], c["channel_id"]) != (lst["account"], host_id, channel_id):
        raise doesnt_fit()
    return c


def verify_chat_command(lst, principal, host_id, channel_id, statement, signature, submit):
    """The host's check of a `!` command: `verify_command`, and that the
    statement is of kind chat and says what the submit does."""
    c = verify_command(lst, principal, host_id, channel_id, statement, signature)
    says = {"request_id": c["run_id"], **{f: c[f] for f in ("session_id", "process_gen", "text")}}
    if c["kind"] != "chat" or says != submit:
        raise doesnt_fit()


def command_request(lst, fields):
    """The app's builder: the statement's bytes, refused as the host would
    refuse them, before the person is asked."""
    statement = encode(fields)
    c = parse(statement)
    if lst["frozen"] or c["account"] != lst["account"]:
        raise doesnt_fit()
    if device_key(lst, c["signer"], c["kind"] == "on")["alg"] != "p256":
        raise Refused("forbidden", "the signer's auth_key isn't P-256")
    return statement


def check_age(age_ms, elapsed_ms):
    """The host's check of a statement it hasn't taken yet, `elapsed_ms` after
    its welcome."""
    if elapsed_ms > age_ms + MAX_DELAY_MS:
        raise Refused("stale_target", "confirmed too long ago")
    if age_ms > elapsed_ms + MAX_AHEAD_MS:
        raise Refused("stale_target", "its time doesn't fit")


# --------------------------------------------------------- the messages

RUN_FIELDS = ["run_id", "device_id", "text", "started_at", "ended_at", "elapsed_ms", "state", "exit_code", "size"]
STATES = ("running", "exited", "stopped", "timed_out", "failed")
MAX_RUNS = 20
MAX_READ_BYTES = 64 * 1024


def is_uuid(v):
    return isinstance(v, str) and UUID4_RE.fullmatch(v) is not None


def is_session(v):
    return isinstance(v, str) and SESSION_RE.fullmatch(v) is not None


def is_number(v, top=MAX_SAFE_INTEGER):
    # In Python a boolean is an int.
    return type(v) is int and 0 <= v <= top


def text_ok(v):
    try:
        check_text(v)
        return True
    except (Refused, TypeError, AttributeError):
        return False


def run_breaks(run):
    if not isinstance(run, dict) or set(run) != set(RUN_FIELDS):
        return "run"
    exited = run["state"] == "exited"
    rules = [
        ("state", run["state"] in STATES),
        ("exit_code", is_number(run["exit_code"], 255) if exited else run["exit_code"] is None),
        ("ended_at", run["ended_at"] is None if run["state"] == "running" else is_number(run["ended_at"])),
        ("run_id", is_uuid(run["run_id"])),
        ("device_id", isinstance(run["device_id"], str) and ID_RE.fullmatch(run["device_id"])),
        ("text", text_ok(run["text"])),
        ("started_at", is_number(run["started_at"])),
        ("elapsed_ms", is_number(run["elapsed_ms"])),
        ("size", is_number(run["size"])),
    ]
    return next((field for field, ok in rules if not ok), None)


def statement_breaks(d, kind):
    try:
        statement = base64.b64decode(d["statement"], validate=True)
    except (ValueError, TypeError):
        return "statement"
    try:
        base64.b64decode(d["signature"], validate=True)
    except (ValueError, TypeError):
        return "signature"
    try:
        got = parse(statement)["kind"]
    except Refused as refused:
        return refused.detail
    return None if got == kind else f"the statement's kind isn't {kind}"


def message_breaks(message):
    """Why a strict reader refuses a message: the field that breaks its rule
    (`fields` for a missing or an unknown one), a statement's reason, or
    None."""
    d = message["data"]
    op = d.get("op")
    on = d.get("on") is True
    keys = {
        "commands_set": ["on", "statement", "signature"] if on else ["on"],
        "command_open": ["session_id"],
        "command_run": ["statement", "signature"],
        "command_stop": ["session_id", "run_id"],
        "command_read": ["session_id", "run_id", "from"],
        "commands": ["on"],
        "command": ["session_id", "run"],
        "command_runs": ["re", "session_id", "runs"],
        "command_text": ["re", "run_id", "from", "text", "next"],
    }[op]
    # An answer's `re`; an event of the same op has none.
    if op in ("commands", "command") and "re" in d:
        keys = ["re"] + keys
    if set(d) != {"v", "op", "id", *keys} or d["v"] != 1:
        return "fields"
    null_session = op in ("command_open", "command_runs") and d["session_id"] is None
    rules = [("id", is_uuid(d["id"]))]
    rules += [(key, is_uuid(d[key])) for key in ("re", "run_id") if key in d]
    if "session_id" in d:
        rules.append(("session_id", null_session or is_session(d["session_id"])))
    if "on" in d:
        rules.append(("on", isinstance(d["on"], bool)))
    if "from" in d:
        rules.append(("from", is_number(d["from"])))
    broken = next((key for key, ok in rules if not ok), None)
    if broken:
        return broken
    if op == "command_run" or on and op == "commands_set":
        return statement_breaks(d, "run" if op == "command_run" else "on")
    if op == "command":
        return run_breaks(d["run"])
    if op == "command_runs":
        runs = d["runs"]
        if not isinstance(runs, list) or len(runs) > (0 if null_session else MAX_RUNS):
            return "runs"
        broken = next(filter(None, map(run_breaks, runs)), None)
        if broken:
            return broken
        return None if len({run["run_id"] for run in runs}) == len(runs) else "runs"
    if op == "command_text":
        text = d["text"]
        if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_READ_BYTES or has_control(text):
            return "text"
        if d["next"] != d["from"] + len(text.encode("utf-8")) or not is_number(d["next"]):
            return "next"
    return None


# --------------------------------------------------------- the vectors

NAME = "session/commands-v1"
NOTE = (
    "The owner's commands (session-v1 R9.19). atem-command-v1 = enc([label, account, signer, host_id, "
    "channel_id, u64(age_ms), kind, session_id, process_gen, run_id, text]), signed over its exact bytes "
    "by the signer's P-256 auth_key: ECDSA over SHA-256, 64 bytes with low S (RFC 6979, so the p256 crate "
    "reproduces each signature byte for byte, while CryptoKit's are randomized). Statements and "
    "signatures are lowercase hex; within a message they are standard base64, as on the wire. The device "
    "list is credentials/device-list-v1.json "
    "(a frozen case carries its fork first); inputs.signers are its members' keys, as in "
    "credentials-v1.json, and one the list never held. statements: read and written exactly; a builder "
    "makes each on the list, and the host accepts each with its signature over the channel of its signer. "
    "parse_refused: refused by the reader, with why. texts: a command's text and the problem that keeps "
    "it from being run (empty, too_long, control_character, hidden_character, other_space or "
    "blank_after_backslash), or null. chat_texts: a prompt's text, and whether it is a ! command of the "
    "chat: the first character of it that shows is !. "
    "requests_refused: what a builder refuses before the "
    "person is asked. verify_refused: what the host refuses, of the statement that came over the channel "
    "channel_id of principal to host_id. chat_submits: the same check for a ! command of the chat, which "
    "came with a prompt submit: submit is the submit's request_id, its binding's session_id and "
    "process_gen, and its prompt; code and detail are null when the host takes it. ages: a statement built age_ms after the welcome that comes "
    "elapsed_ms after it, taken or refused. code and detail are the session error's. requests and "
    "requests_malformed: messages an app sends, read or refused by the host; read and refused: messages a "
    "host sends, read or refused by an app; why is the field that breaks its rule, fields for a missing or "
    "an unknown one, or the statement's own reason. not_strict: messages, as text, that aren't strict JSON, "
    "for a number above 2^53-1. Generated by scripts/gen-command-vectors.py, which "
    "derives every expectation from the readers and rules written in it."
)

HOST = "dev-1"
CHANNEL = "0123456789abcdef0123456789abcdef"
SES = "ses-aaaaaaaaaaaa"
GEN = "44444444-4444-4444-8444-444444444444"
RUN = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b"
OTHER_RUN = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a"
V1 = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
ID = "aaaaaaaa-0000-4000-8000-0000000000e1"
RE = "aaaaaaaa-0000-4000-8000-0000000000e2"
AT = 1_793_264_005_000


def build(directory):
    credentials = os.path.join(directory, "..", "credentials")
    with open(os.path.join(credentials, "device-list-v1.json"), encoding="utf-8") as f:
        fixture = json.load(f)
    with open(os.path.join(credentials, "credentials-v1.json"), encoding="utf-8") as f:
        cred = json.load(f)

    # The keys, and the known answer: mgr-1's signature of the directory.
    secrets = {m["device_id"]: (m["alg"], bytes.fromhex(m["secret"])) for m in cred["inputs"]["device_list"]}
    absent = cred["inputs"]["absent_signer"]
    secrets[absent["device_id"]] = ("p256", bytes.fromhex(absent["p256_secret"]))
    known = cred["directory"]
    assert p256_sign(secrets["mgr-1"][1], bytes.fromhex(known["statement"])).hex() == known["signature"], "RFC 6979"
    lists = {frozen: list_model(fixture, frozen) for frozen in (False, True)}
    lst = lists[False]
    for device_id, m in lst["members"].items():
        alg, secret = secrets[device_id]
        assert (alg, public_of(alg, secret)) == (m["alg"], m["pub"]), device_id
    assert absent["device_id"] not in lst["members"]

    def on(signer="mgr-1", **changes):
        fields = {"account": lst["account"], "signer": signer, "host_id": HOST, "channel_id": CHANNEL, "age_ms": 1200}
        return dict(fields, kind="on", session_id="", process_gen="", run_id=RUN, text="") | changes

    def run(signer="mgr-1", **changes):
        return on(signer, kind="run", session_id=SES, process_gen=GEN, text="git status") | changes

    def chat(signer="mgr-1", **changes):
        return run(signer, kind="chat", text="!git status") | changes

    def sign_as(device_id, statement):
        alg, secret = secrets[device_id]
        return p256_sign(secret, statement) if alg == "p256" else ed25519.Ed25519PrivateKey.from_private_bytes(secret).sign(statement)

    def derived(want, function, *args):
        """The refusal `function` comes to, which is the one meant: `want`,
        a detail."""
        try:
            function(*args)
        except Refused as refused:
            assert refused.detail == want, (refused.detail, want)
            return {"code": refused.code, "detail": refused.detail}
        raise AssertionError(f"accepted, not {want}")

    statements = []
    for name, fields in [
        ("on", on()),
        ("on_at_once", on(age_ms=0)),
        ("run", run()),
        ("run_by_a_device_without_manage", run("viewer-1", text="cargo test")),
        ("run_of_the_highest_age", run(age_ms=MAX_SAFE_INTEGER)),
        ("run_of_many_lines", run(text="cd crates\n\tcargo test -- \"naïve 日本\" \U0001f680\n\n# \u2764\ufe0f done\n")),
        ("run_of_one_byte", run(text="w")),
        ("run_of_the_longest_text", run(text="x" * MAX_TEXT_BYTES)),
        ("chat", chat()),
        ("chat_by_a_device_without_manage", chat("viewer-1", text="!cargo test")),
        ("chat_with_blanks_in_it", chat(text="! ls\t\"naïve 日本\" ")),
        ("chat_of_two_signs", chat(text="!!")),
        ("chat_of_the_longest_text", chat(text="!" + "x" * (MAX_TEXT_BYTES - 1))),
    ]:
        statement = command_request(lst, fields)
        signature = sign_as(fields["signer"], statement)
        principal = {"kind": "native", "device_id": fields["signer"]}
        assert verify_command(lst, principal, HOST, CHANNEL, statement, signature) == fields, name
        statements.append({"name": name, "fields": fields, "statement": statement.hex(), "signature": signature.hex()})

    good = encode(run())
    hidden = "text has a hidden character"
    blank = "text has a space after the \\ at a line's end"
    starts = "a ! command starts with the !"
    raw = lambda name, value: enc([LABEL] + [value if f == name else v for f, v in zip(FIELDS, raw_fields(run()))])
    parse_refused = [
        {"name": name, "statement": statement.hex(), "why": derived(why, parse, statement)["detail"]}
        for name, statement, why in [
            ("over_32_kib", encode(run(text="x" * MAX_STATEMENT_BYTES)), "a command statement is at most 32 KiB"),
            ("cut_short", good[:-1], "truncated"),
            ("bytes_after_it", good + b"\x00\x00", "truncated"),
            ("nothing", b"", "unexpected label"),
            ("another_label", enc(["atem-host-lock-v1"] + raw_fields(run())), "unexpected label"),
            ("ten_fields", enc([LABEL] + raw_fields(run())[:-1]), "a command statement has 11 fields"),
            ("twelve_fields", good + enc([""]), "a command statement has 11 fields"),
            ("account_empty", encode(run(account="")), "account is empty or not UTF-8"),
            ("account_not_utf8", raw("account", b"\xff"), "account is empty or not UTF-8"),
            ("signer_with_a_space", encode(run(signer="mgr 1")), "signer is outside the id rule"),
            ("host_id_empty", encode(run(host_id="")), "host_id is outside the id rule"),
            ("channel_id_upper_case", encode(run(channel_id=CHANNEL.upper())), "channel_id isn't 32 lowercase hex characters"),
            ("channel_id_31_characters", encode(run(channel_id=CHANNEL[1:])), "channel_id isn't 32 lowercase hex characters"),
            ("age_ms_of_7_bytes", raw("age_ms", b"\x00" * 7), "age_ms isn't 8 bytes"),
            ("age_ms_as_text", raw("age_ms", b"1200"), "age_ms isn't 8 bytes"),
            ("age_ms_above_2_53", encode(run(age_ms=MAX_SAFE_INTEGER + 1)), "age_ms is above 2^53-1"),
            ("kind_off", encode(on(kind="off")), "kind isn't on, run or chat"),
            ("on_with_a_session", encode(on(session_id=SES)), "session_id isn't empty with on"),
            ("on_with_a_process_gen", encode(on(process_gen=GEN)), "process_gen isn't empty with on"),
            ("on_without_a_run_id", encode(on(run_id="")), "run_id isn't a lowercase UUID v4"),
            ("on_with_a_text", encode(on(text="ls")), "text isn't empty with on"),
            ("run_without_a_session", encode(run(session_id="")), "session_id isn't a session id"),
            ("session_id_upper_case", encode(run(session_id="ses-AAAAAAAAAAAA")), "session_id isn't a session id"),
            ("process_gen_v1", encode(run(process_gen=V1)), "process_gen isn't a lowercase UUID v4"),
            ("run_id_upper_case", encode(run(run_id=RUN.upper())), "run_id isn't a lowercase UUID v4"),
            ("run_id_v1", encode(run(run_id=V1)), "run_id isn't a lowercase UUID v4"),
            ("text_not_utf8", raw("text", b"ls \xc3"), "text isn't UTF-8"),
            ("text_empty", encode(run(text="")), "text is empty"),
            ("text_over_16_kib", encode(run(text="x" * (MAX_TEXT_BYTES + 1))), "text is over 16 KiB"),
            *(
                (f"text_with_u{ord(c):04x}", encode(run(text=f"ls{c}-l")), "text has a control character")
                for c in "\x00\r\x1b\x7f\x85"
            ),
            ("text_with_a_hidden_character", encode(run(text="ls \u202e-l")), hidden),
            ("text_with_another_space", encode(run(text="ls\u00a0-l")), "text has a space other than the ordinary one"),
            ("text_with_a_blank_after_a_backslash", encode(run(text="ls \\ \n-l")), blank),
            ("the_first_field_decides", encode(run(host_id="", text="")), "host_id is outside the id rule"),
            ("kind_in_upper_case", encode(chat(kind="CHAT")), "kind isn't on, run or chat"),
            ("chat_without_a_session", encode(chat(session_id="")), "session_id isn't a session id"),
            ("chat_without_a_process_gen", encode(chat(process_gen="")), "process_gen isn't a lowercase UUID v4"),
            ("chat_without_a_run_id", encode(chat(run_id="")), "run_id isn't a lowercase UUID v4"),
            *(
                (f"chat_{name}", encode(chat(text=text)), why)
                for name, text, why in [
                    ("text_empty", "", "text is empty"),
                    ("text_over_16_kib", "!" + "x" * MAX_TEXT_BYTES, "text is over 16 KiB"),
                    ("with_a_control_character", "!ls\r", "text has a control character"),
                    ("with_a_hidden_character_first", "\ufeff!ls", hidden),
                    ("with_another_space_first", "\u00a0!ls", "text has a space other than the ordinary one"),
                    ("with_a_blank_after_a_backslash", "!ls \\ \n-l", blank),
                    ("without_its_sign", "git status", starts),
                    ("with_a_blank_first", " !git status", starts),
                    ("with_a_line_feed_first", "\n!git status", starts),
                    ("with_a_wide_sign", "\uff01git status", starts),
                    ("of_the_sign_alone", "!", "a ! command is empty"),
                    ("of_blanks_after_the_sign", "! \t", "a ! command is empty"),
                    ("of_a_line_feed_after_the_sign", "!\n", "a ! command is empty"),
                    ("of_two_lines", "!git status\ngit log", "a command is one line"),
                    ("with_a_line_feed_last", "!git status\n", "a command is one line"),
                ]
            ),
        ]
    ]

    # The review's text: X shows as nothing or as a space, so a person reads a
    # comment, and the shell runs the rest.
    def comment(c):
        return f"echo done {c}# ; echo RAN"

    def named(problem, characters):
        return [(f"{problem}_u{ord(c):04x}", problem, comment(c)) for c in characters]

    formats = "\u00ad\u0600\u061c\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064"
    formats += "\u2066\u2067\u2068\u2069\u206a\ufeff\ufff9\U000e0001\U000e0020\U000e007f"
    others = "\u2028\u2029\u034f\u115f\u17b4\u2065\u2800\u3164\uffa0\ufff0\U000e0000\U000e0080\U000e0fff"
    selectors = "\u180b\u180f\ufe00\ufe0e\ufe0f\U000e0100"
    empty = "\U0001d159\U00013441\U00013442\U00016fe4\ufffc\ufdd0\ufdef\ufffe\uffff\U0001fffe\U0010ffff"
    spaces = "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
    flag = "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f"
    texts = []
    for name, problem, text in [
        ("lines_and_tabs", None, "cd crates\n\tcargo test\n"),
        ("a_heart", None, "\u2764\ufe0f"),
        ("a_heart_before_ascii", None, "git commit -m \"\u2764\ufe0f ok\u2764\ufe0f\""),
        ("a_family", None, "echo \U0001f468\u200d\U0001f469\u200d\U0001f467 ok"),
        ("a_rainbow_flag", None, "echo \U0001f3f3\ufe0f\u200d\U0001f308"),
        ("a_skin_tone_and_a_joiner", None, "echo \U0001f469\U0001f3fd\u200d\U0001f4bb"),
        ("a_flag_of_letters", None, "echo \U0001f1ef\U0001f1f5"),
        ("a_flag_of_tags", None, f"echo {flag}"),
        ("a_flag_of_tags_before_ascii", None, f"echo {flag}# ok"),
        ("persian_with_a_non_joiner", None, "ls \u062e\u0627\u0646\u0647\u200c\u06cc"),
        ("a_name_with_its_selector", None, "ls \u845b\U000e0100"),
        ("a_decomposed_accent", None, "ls e\u0301cole"),
        ("hebrew", None, "ls \u05e9\u05dc\u05d5\u05dd"),
        ("chinese", None, "ls \u4e2d\u6587"),
        ("thai", None, "ls \u0e20\u0e32\u0e29\u0e32\u0e17\u0e35\u0e48"),
        ("hebrew_with_points", None, "ls \u05e9\u05c1\u05b8\u05dc\u05d5\u05b9\u05dd"),
        ("hindi", None, "ls \u0939\u093f\u0928\u094d\u0926\u0940"),
        ("khmer_with_its_stacking_mark", None, "ls \u1781\u17d2\u1798\u17c2\u179a"),
        ("burmese_with_its_stacking_mark", None, "ls \u1019\u1014\u1039\u1010\u101c\u1031\u1038"),
        ("tifinagh_with_its_joiner", None, "ls \u2d3d\u2d7f\u2d5c"),
        ("a_brahmi_number_with_its_joiner", None, "ls \U00011064\U0001107f\U00011053"),
        ("an_accent_on_an_ascii_letter_before_a_sign", None, "echo cafe\u0301; ls"),
        ("an_enclosing_mark_on_a_digit", None, "echo 1\u20e3 ok"),
        ("the_quran_with_pause_marks", None, "grep '\u0631\u064e\u064a\u0652\u0628\u064e \u06db \u0641\u0650\u064a\u0647\u0650 \u06db \u0647' q"),
        ("a_line_joined_to_the_next", None, "cargo test \\\n  --all"),
        ("two_backslashes_and_a_blank", None, "echo \\\\ \nls"),
        ("four_backslashes_and_a_blank", None, "echo \\\\\\\\\t\nls"),
        ("a_blank_after_a_backslash_in_a_line", None, "ls a\\ b\nls"),
        ("a_blank_after_the_last_lines_backslash", None, "ls\nls a\\ "),
        ("a_blank_before_a_line_feed", None, "ls \t\nls"),
        ("a_letter_that_looks_like_another", None, "\u0435cho ok"),
        ("a_private_use_character", None, "echo \ue001"),
        ("the_longest", None, "x" * MAX_TEXT_BYTES),
        ("empty", "empty", ""),
        ("one_byte_too_long", "too_long", "x" * (MAX_TEXT_BYTES + 1)),
        ("too_long_in_bytes", "too_long", "\u00e9" * (MAX_TEXT_BYTES // 2 + 1)),
        *named("control_character", "\x00\x0b\r\x1b\x7f\x85"),
        *named("hidden_character", formats + others + selectors + empty),
        ("a_space_after_a_joining_backslash", "blank_after_backslash", "echo cleaning \\ \nrm x"),
        ("a_tab_after_a_joining_backslash", "blank_after_backslash", "echo cleaning \\\t\nrm x"),
        ("blanks_after_a_joining_backslash", "blank_after_backslash", "ls\necho cleaning \\ \t \n\nls"),
        ("three_backslashes_and_a_blank", "blank_after_backslash", "echo \\\\\\ \nrm x"),
        ("a_mark_first", "hidden_character", "\u0301ls"),
        ("a_mark_after_a_space", "hidden_character", comment("\u0301")),
        ("a_mark_after_a_tab", "hidden_character", "ls\t\u05b8"),
        ("a_mark_after_a_line_feed", "hidden_character", "ls\n\u0e35ls"),
        ("a_mark_between_two_spaces", "hidden_character", "ls \u0301 -l"),
        ("an_enclosing_mark_after_a_space", "hidden_character", comment("\u20dd")),
        ("a_spacing_mark_after_a_space", "hidden_character", comment("\u0903")),
        ("a_pause_mark_before_a_comments_sign", "hidden_character", comment("\u06db")),
        ("a_pause_mark_first", "hidden_character", "\u06db ls"),
        ("two_pause_marks_after_a_space", "hidden_character", "ls \u06db\u06db -l"),
        *((f"u{ord(c):04x}_in_an_and", "hidden_character", f"false &{c}& echo RAN") for c in JOINING_MARKS),
        *((f"u{ord(c):04x}_after_a_letter", "hidden_character", f"ls a{c}b") for c in JOINING_MARKS),
        ("a_joining_mark_after_a_digit", "hidden_character", "ls 1\u2d7f"),
        ("a_joining_mark_after_an_accent_on_ascii", "hidden_character", "ls e\u0301\u2d7f"),
        ("an_accent_in_an_and", "hidden_character", "false &\u0301& echo RAN"),
        ("an_equals_sign_struck_through", "hidden_character", "A=\u0338b"),
        ("a_mark_after_a_backslash", "hidden_character", "echo cleaning \\\u0323\nrm x"),
        ("a_pause_mark_after_a_sign", "hidden_character", "false &\u06db & echo RAN"),
        *named("other_space", spaces),
        ("a_joiner_first", "hidden_character", "\u200d\u4e2d"),
        ("a_joiner_last", "hidden_character", "ls \u4e2d\u200d"),
        ("a_joiner_twice", "hidden_character", "ls \u4e2d\u200d\u200d\u6587"),
        ("a_joiner_after_ascii", "hidden_character", "ls x\u200d\u4e2d"),
        ("a_joiner_before_ascii", "hidden_character", "ls \u4e2d\u200dx"),
        ("a_joiner_after_an_accent_on_ascii", "hidden_character", "ls e\u0301\u200d\u4e2d"),
        ("a_joiner_before_a_line_feed", "hidden_character", "ls \u4e2d\u200c\nls"),
        ("a_selector_first", "hidden_character", "\ufe0fls"),
        ("a_selector_after_ascii", "hidden_character", "echo 1\ufe0f\u20e3"),
        ("a_selector_twice", "hidden_character", "echo \u2764\ufe0f\ufe0f"),
        ("a_selector_after_an_accent", "hidden_character", "echo \u0439\u0301\ufe0f"),
        ("a_flag_of_tags_without_its_end", "hidden_character", f"echo {flag[:-1]}"),
        ("a_flag_with_an_end_and_no_tag", "hidden_character", "echo \U0001f3f4\U000e007f"),
        ("a_tag_after_the_flags_end", "hidden_character", f"echo {flag}\U000e007f"),
        ("too_long_before_a_control_character", "too_long", "\r" * (MAX_TEXT_BYTES + 1)),
        ("a_control_character_before_a_hidden_one", "control_character", "\u200bls\r"),
        ("a_hidden_character_before_a_space", "hidden_character", "ls\u00a0-l\u200b"),
        ("a_hidden_character_before_a_blank_after_a_backslash", "hidden_character", "ls \\ \n-l\u200b"),
        ("another_space_before_a_blank_after_a_backslash", "other_space", "ls \\ \n-l\u00a0x"),
    ]:
        try:
            check_text(text)
            got = None
        except Refused as refused:
            got = {
                "text is empty": "empty",
                "text is over 16 KiB": "too_long",
                "text has a control character": "control_character",
                hidden: "hidden_character",
                blank: "blank_after_backslash",
            }.get(refused.detail, "other_space")
        assert got == problem, (name, got)
        texts.append({"name": name, "text": text, "problem": problem})

    chat_texts = []
    for expected, group in {
        True: {
            "a_command": "!ls",
            "the_sign_alone": "!",
            "two_signs": "!!",
            "a_space_first": " !ls",
            "a_line_feed_and_a_tab_first": "\n\t!ls",
            "a_no_break_space_and_a_zero_width_one_first": "\u00a0\u200b !ls",
            "a_line_separator_first": "\u2028!ls",
            "a_byte_order_mark_first": "\ufeff!ls",
            "a_direction_mark_first": "\u200e!ls",
            "a_tag_first": "\U000e0001!ls",
            "a_braille_blank_first": "\u2800!ls",
            "a_hangul_filler_first": "\u3164!ls",
            "a_halfwidth_hangul_filler_first": "\uffa0!ls",
            "a_hangul_choseong_filler_first": "\u115f!ls",
            "a_hangul_jungseong_filler_first": "\u1160!ls",
            "a_grapheme_joiner_first": "\u034f!ls",
            "a_khmer_inherent_vowel_first": "\u17b4!ls",
            "a_mongolian_selector_first": "\u180b!ls",
            "an_emoji_selector_first": "\ufe0f!ls",
            "an_ideograph_selector_first": "\U000e0100!ls",
            "several_of_them_first": " \u2800\ufe0f\n\u3164!ls",
        },
        False: {
            "nothing": "",
            "blanks_alone": " \u2800\n",
            "a_word": "ls",
            "the_sign_later": "ls !",
            "a_blank_then_a_word": "\u2800ls!",
            "a_command_of_the_agents": "/config",
            "a_backslash_first": "\\!ls",
            "a_control_character_first": "\x1b!ls",
            "a_fullwidth_sign": "\uff01ls",
            "an_inverted_sign": "\u00a1ls",
        },
    }.items():
        for name, text in group.items():
            assert is_chat_command(text) == expected, name
            chat_texts.append({"name": name, "text": text, "chat": expected})

    ages = []
    late, ahead = "confirmed too long ago", "its time doesn't fit"
    for name, age_ms, elapsed_ms, detail in [
        ("at_once", 0, 0, None),
        ("after_five_minutes", 1200, 1200 + MAX_DELAY_MS, None),
        ("a_millisecond_later", 1200, 1201 + MAX_DELAY_MS, late),
        ("held_back_for_hours", 60_000, 8 * 3_600_000, late),
        ("30_seconds_ahead", 1000 + MAX_AHEAD_MS, 1000, None),
        ("a_millisecond_more", 1001 + MAX_AHEAD_MS, 1000, ahead),
        ("the_highest_age", MAX_SAFE_INTEGER, MAX_SAFE_INTEGER, None),
        ("the_highest_age_at_once", MAX_SAFE_INTEGER, 0, ahead),
    ]:
        if detail:
            verdict = derived(detail, check_age, age_ms, elapsed_ms)
        else:
            check_age(age_ms, elapsed_ms)
            verdict = {"code": None, "detail": None}
        ages.append({"name": name, "age_ms": age_ms, "elapsed_ms": elapsed_ms, **verdict})

    fit = "the signature doesn't fit"
    not_p256 = "the signer's auth_key isn't P-256"
    requests_refused = [
        {"name": name, "frozen": frozen, "fields": fields, **derived(detail, command_request, lists[frozen], fields)}
        for name, frozen, fields, detail in [
            ("text_with_a_hidden_character", False, run(text=comment("\u200b")), hidden),
            ("text_with_another_space", False, run(text=comment("\u3000")), "text has a space other than the ordinary one"),
            ("text_with_a_blank_after_a_backslash", False, run(text="echo cleaning \\ \nrm x"), blank),
            ("text_empty", False, run(text=""), "text is empty"),
            ("another_account", False, run(account="acct-2"), fit),
            ("a_frozen_list", True, run(), fit),
            ("on_without_manage", False, on("viewer-1"), "needs manage"),
            ("a_removed_device", False, run("mgr-old"), "needs control"),
            ("a_service", False, run("svc-1"), "needs control"),
            ("a_device_the_list_never_held", False, on("mgr-new"), "needs control"),
            ("on_by_an_ed25519_manager", False, on("mgr-ed"), not_p256),
            ("run_by_an_ed25519_device", False, run("mgr-ed"), not_p256),
            ("chat_without_its_sign", False, chat(text="git status"), starts),
            ("chat_of_the_sign_alone", False, chat(text="!"), "a ! command is empty"),
            ("chat_of_two_lines", False, chat(text="!ls\npwd"), "a command is one line"),
            ("chat_by_a_removed_device", False, chat("mgr-old"), "needs control"),
            ("chat_by_a_service", False, chat("svc-1"), "needs control"),
            ("chat_by_an_ed25519_device", False, chat("mgr-ed"), not_p256),
        ]
    ]

    def native(device_id):
        return {"kind": "native", "device_id": device_id}

    def arrived(name, fields, how):
        """A statement as it came to a host, and what the host's check takes of
        it; `how` is what isn't as usual."""
        statement = encode(fields)
        signature = how["signature"] if "signature" in how else sign_as(fields["signer"], statement)
        case = {
            "name": name,
            "frozen": how.get("frozen", False),
            "principal": how.get("principal", native(fields["signer"])),
            "host_id": how.get("host_id", HOST),
            "channel_id": how.get("channel_id", CHANNEL),
            "statement": statement.hex(),
            "signature": signature.hex(),
        }
        return case, (lists[case["frozen"]], case["principal"], case["host_id"], case["channel_id"], statement, signature)

    verify_refused = []
    for name, detail, fields, how in [
        ("a_text_outside_the_rule", "text has a control character", run(text="ls\r"), {}),
        ("a_text_with_a_hidden_character", hidden, run(text=comment("\u200b")), {}),
        ("a_bad_text_before_another_device", "text is empty", run("mgr-new", text=""), {"principal": native("mgr-1")}),
        ("another_devices_channel", fit, run(), {"principal": native("viewer-1")}),
        ("a_services_channel", fit, run(), {"principal": {"kind": "service", "device_id": "mgr-1"}}),
        ("a_frozen_list", fit, run(), {"frozen": True}),
        ("another_device_before_its_rights", fit, run("mgr-old"), {"principal": native("mgr-1")}),
        ("on_without_manage", "needs manage", on("viewer-1"), {}),
        ("a_removed_device", "needs control", run("mgr-old"), {}),
        ("on_by_a_removed_device", "needs control", on("mgr-old"), {}),
        ("a_service", "needs control", run("svc-1"), {}),
        ("a_device_the_list_never_held", "needs control", run("mgr-new"), {}),
        ("rights_before_the_signature", "needs manage", on("viewer-1"), {"signature": b"\x01" * 64}),
        ("another_devices_signature", fit, run(), {"signature": sign_as("viewer-1", good)}),
        ("the_signature_of_another_text", fit, run(), {"signature": sign_as("mgr-1", encode(run(text="git log")))}),
        ("a_high_s", fit, run(), {"signature": high_s(sign_as("mgr-1", good))}),
        ("on_by_an_ed25519_manager", fit, on("mgr-ed"), {}),
        ("run_by_an_ed25519_device", fit, run("mgr-ed"), {}),
        ("a_signature_of_63_bytes", fit, run(), {"signature": sign_as("mgr-1", good)[:63]}),
        ("no_signature", fit, run(), {"signature": b""}),
        ("another_account", fit, run(account="acct-2"), {}),
        ("another_host", fit, run(), {"host_id": "dev-2"}),
        ("another_channel", fit, run(), {"channel_id": CHANNEL[::-1]}),
        ("a_chat_with_a_blank_first", starts, chat(text=" !ls"), {}),
        ("a_chat_by_a_removed_device", "needs control", chat("mgr-old"), {}),
        ("a_run_signed_as_a_chat", fit, run(text="!ls"), {"signature": sign_as("mgr-1", encode(chat(text="!ls")))}),
        ("a_chat_signed_as_a_run", fit, chat(text="!ls"), {"signature": sign_as("mgr-1", encode(run(text="!ls")))}),
    ]:
        case, args = arrived(name, fields, how)
        verify_refused.append({**case, **derived(detail, verify_command, *args)})

    chat_submits = []
    for name, detail, fields, submit, how in [
        ("fits", None, chat(), {}, {}),
        ("from_a_device_without_manage", None, chat("viewer-1"), {}, {}),
        ("another_request_id", fit, chat(), {"request_id": OTHER_RUN}, {}),
        ("another_session", fit, chat(), {"session_id": "ses-bbbbbbbbbbbb"}, {}),
        ("another_process", fit, chat(), {"process_gen": OTHER_RUN}, {}),
        ("another_text", fit, chat(), {"text": "!git status -s"}, {}),
        ("a_blank_more_in_the_text", fit, chat(), {"text": "!git status "}, {}),
        ("a_run_of_the_same_text", fit, run(text="!git status"), {}, {}),
        ("the_switch", fit, on(), {"session_id": SES, "process_gen": GEN, "text": "!git status"}, {}),
        ("a_bad_text", starts, chat(text=" !git status"), {}, {}),
        ("a_removed_device", "needs control", chat("mgr-old"), {}, {}),
        ("a_services_channel", fit, chat(), {}, {"principal": {"kind": "service", "device_id": "svc-1"}}),
        ("another_devices_signature", fit, chat(), {}, {"signature": sign_as("viewer-1", encode(chat()))}),
        ("another_channel", fit, chat(), {}, {"channel_id": CHANNEL[::-1]}),
        ("a_frozen_list", fit, chat(), {}, {"frozen": True}),
    ]:
        case, args = arrived(name, fields, how)
        submit = {"request_id": fields["run_id"], **{f: fields[f] for f in ("session_id", "process_gen", "text")}, **submit}
        if detail:
            verdict = derived(detail, verify_chat_command, *args, submit)
        else:
            verify_chat_command(*args, submit)
            verdict = {"code": None, "detail": None}
        chat_submits.append({**case, "submit": submit, **verdict})

    # The messages: each good one, and it with one thing changed.
    def data(op, **fields):
        return {"v": 1, "op": op, "id": ID, **fields}

    def signed(fields):
        return {"statement": b64(encode(fields)), "signature": b64(sign_as(fields["signer"], encode(fields)))}

    def without(d, field):
        return {k: v for k, v in d.items() if k != field}

    def a_run(**changes):
        run_ = {"run_id": RUN, "device_id": "mgr-1", "text": "git status", "started_at": AT, "ended_at": None}
        return {**run_, "elapsed_ms": 1200, "state": "running", "exit_code": None, "size": 0, **changes}

    def ended(state="exited", code=0, **changes):
        return a_run(**{"ended_at": AT + 1200, "state": state, "exit_code": code, "size": 512, **changes})

    def messages(cases, refused=False):
        out = []
        for case in cases:
            message = {"type": "session", "data": case[1]}
            why = message_breaks(message)
            assert why == (case[2] if refused else None), (case[0], why)
            out.append({"name": case[0], "message": message, **({"why": why} if refused else {})})
        return out

    turn_on = data("commands_set", on=True, **signed(on()))
    turn_off = data("commands_set", on=False)
    open_ = data("command_open", session_id=SES)
    start = data("command_run", **signed(run()))
    stop = data("command_stop", session_id=SES, run_id=RUN)
    read = data("command_read", session_id=SES, run_id=RUN, **{"from": 0})
    requests = messages([
        ("commands_set_on", turn_on),
        ("commands_set_off", turn_off),
        ("command_open", open_),
        ("command_open_ends", dict(open_, session_id=None)),
        ("command_run", start),
        ("command_stop", stop),
        ("command_read", read),
        ("command_read_from_far_in", dict(read, **{"from": MAX_SAFE_INTEGER})),
    ])
    requests_malformed = messages(
        [
            ("commands_set_without_on", without(turn_off, "on"), "fields"),
            ("commands_set_on_without_a_statement", without(turn_on, "statement"), "fields"),
            ("commands_set_on_without_a_signature", without(turn_on, "signature"), "fields"),
            ("commands_set_off_with_a_statement", dict(turn_on, on=False), "fields"),
            ("commands_set_on_a_string", dict(turn_off, on="true"), "on"),
            ("commands_set_with_a_run", dict(turn_on, **signed(run())), "the statement's kind isn't on"),
            ("commands_set_with_a_chat", dict(turn_on, **signed(chat())), "the statement's kind isn't on"),
            ("command_run_with_an_on", dict(start, **signed(on())), "the statement's kind isn't run"),
            ("command_run_with_a_chat", dict(start, **signed(chat())), "the statement's kind isn't run"),
            ("command_run_no_base64", dict(start, statement="*"), "statement"),
            ("command_run_signature_no_base64", dict(start, signature="*"), "signature"),
            ("command_run_a_bad_text", dict(start, **signed(run(text="ls\r"))), "text has a control character"),
            ("command_run_names_its_session_twice", dict(start, session_id=SES), "fields"),
            ("command_run_id_no_uuid", dict(start, id="run-1"), "id"),
            ("command_open_without_a_session", without(open_, "session_id"), "fields"),
            ("command_open_a_bad_session", dict(open_, session_id="atem"), "session_id"),
            ("command_open_another_version", dict(open_, v=2), "fields"),
            ("command_stop_without_a_session", dict(stop, session_id=None), "session_id"),
            ("command_stop_a_bad_run", dict(stop, run_id=V1), "run_id"),
            ("command_stop_with_a_binding", dict(stop, binding={}), "fields"),
            ("command_read_from_below_0", dict(read, **{"from": -1}), "from"),
            ("command_read_from_a_string", dict(read, **{"from": "0"}), "from"),
        ],
        refused=True,
    )

    commands = data("commands", on=True)
    command = data("command", session_id=SES, run=a_run())
    runs = data("command_runs", re=RE, session_id=SES, runs=[ended(), a_run(run_id=OTHER_RUN)])
    text = data("command_text", re=RE, run_id=RUN, **{"from": 7}, text="ok é\n", next=13)
    many = [ended(run_id=f"aaaaaaaa-0000-4000-8000-{i:012x}") for i in range(MAX_RUNS + 1)]
    sent = messages([
        ("commands_event_on", commands),
        ("commands_event_off", dict(commands, on=False)),
        ("commands_answer", dict(commands, re=RE)),
        ("command_event", command),
        ("command_answer", dict(command, re=RE)),
        ("command_exited", dict(command, run=ended())),
        ("command_exited_255", dict(command, run=ended(code=255))),
        ("command_stopped", dict(command, run=ended("stopped", None))),
        ("command_timed_out", dict(command, run=ended("timed_out", None))),
        ("command_failed", dict(command, run=ended("failed", None, size=0))),
        ("command_with_a_text_of_many_lines", dict(command, run=a_run(text="cd crates\n\tcargo test é"))),
        ("command_runs", runs),
        ("command_runs_none", dict(runs, runs=[])),
        ("command_runs_20", dict(runs, runs=many[:MAX_RUNS])),
        ("command_runs_no_session", dict(runs, session_id=None, runs=[])),
        ("command_text", text),
        ("command_text_nothing_new", dict(text, text="", next=7)),
    ])

    def runs_of(*entries):
        return dict(runs, runs=list(entries))

    refused = messages(
        [
            ("commands_without_on", without(commands, "on"), "fields"),
            ("commands_with_a_reason", dict(commands, reason="off"), "fields"),
            ("commands_another_version", dict(commands, v=2), "fields"),
            ("commands_on_null", dict(commands, on=None), "on"),
            ("commands_id_no_uuid", dict(commands, id="1"), "id"),
            ("commands_re_null", dict(commands, re=None), "re"),
            ("command_without_a_run", without(command, "run"), "fields"),
            ("command_without_a_session", dict(command, session_id=None), "session_id"),
            ("command_re_v1", dict(command, re=V1), "re"),
            ("command_run_null", dict(command, run=None), "run"),
            ("command_run_without_size", dict(command, run=without(a_run(), "size")), "run"),
            ("command_run_with_output", dict(command, run=a_run(output="")), "run"),
            *(
                (f"command_{name}", dict(command, run=broken), field)
                for name, broken, field in [
                    ("run_id_v1", a_run(run_id=V1), "run_id"),
                    ("device_id_with_a_space", a_run(device_id="mgr 1"), "device_id"),
                    ("text_empty", a_run(text=""), "text"),
                    ("text_with_a_control_character", a_run(text="ls\x1b"), "text"),
                    ("text_with_a_hidden_character", a_run(text=comment("\u200b")), "text"),
                    ("text_with_another_space", a_run(text=comment("\u3000")), "text"),
                    ("started_at_null", a_run(started_at=None), "started_at"),
                    ("running_with_ended_at", a_run(ended_at=AT), "ended_at"),
                    ("exited_without_ended_at", ended(ended_at=None), "ended_at"),
                    ("elapsed_ms_below_0", a_run(elapsed_ms=-1), "elapsed_ms"),
                    ("an_unknown_state", a_run(state="paused"), "state"),
                    ("running_with_an_exit_code", a_run(exit_code=0), "exit_code"),
                    ("exited_without_a_code", ended(code=None), "exit_code"),
                    ("exit_code_256", ended(code=256), "exit_code"),
                    ("size_a_string", a_run(size="0"), "size"),
                ]
            ),
            ("command_runs_without_re", without(runs, "re"), "fields"),
            ("command_runs_no_list", dict(runs, runs={}), "runs"),
            ("command_runs_21", dict(runs, runs=many), "runs"),
            ("command_runs_a_run_twice", runs_of(a_run(), ended()), "runs"),
            ("command_runs_runs_of_no_session", dict(runs, session_id=None), "runs"),
            ("command_runs_a_bad_run", runs_of(a_run(state="paused")), "state"),
            ("command_text_without_next", without(text, "next"), "fields"),
            ("command_text_from_null", dict(text, **{"from": None}), "from"),
            ("command_text_a_bad_run", dict(text, run_id="run-1"), "run_id"),
            ("command_text_with_a_colour", dict(text, text="\x1b[0m", next=11), "text"),
            ("command_text_next_counts_characters", dict(text, next=12), "next"),
            ("command_text_over_64_kib", dict(text, text="x" * (MAX_READ_BYTES + 1), next=MAX_READ_BYTES + 8), "text"),
        ],
        refused=True,
    )

    high = MAX_SAFE_INTEGER + 1
    not_strict = [
        {"name": name, "sender": sender, "message_json": json.dumps({"type": "session", "data": d})}
        for name, sender, d in [
            ("command_read_from_above_2_53", "app", dict(read, **{"from": high})),
            ("command_size_above_2_53", "host", dict(command, run=a_run(size=high))),
            ("command_started_at_above_2_53", "host", dict(command, run=a_run(started_at=high))),
            ("command_text_from_above_2_53", "host", dict(text, **{"from": high}, text="", next=high)),
        ]
    ]

    standing = {
        "mgr-1": "a current manager, P-256",
        "mgr-ed": "a current manager, Ed25519",
        "viewer-1": "a current device with control, without manage",
        "mgr-old": "removed",
        "svc-1": "a service",
        absent["device_id"]: "absent from the list",
    }
    return {
        "name": NAME,
        "kind": "vectors",
        "requires": "commands",
        "note": NOTE,
        "inputs": {
            "device_list": "credentials/device-list-v1.json",
            "account": lst["account"],
            "host_id": HOST,
            "channel_id": CHANNEL,
            "signers": [
                {"device_id": d, "alg": secrets[d][0], "secret": secrets[d][1].hex(), "pub": public_of(*secrets[d]).hex(), "standing": s}
                for d, s in standing.items()
            ],
        },
        "statements": statements,
        "parse_refused": parse_refused,
        "texts": texts,
        "chat_texts": chat_texts,
        "requests_refused": requests_refused,
        "verify_refused": verify_refused,
        "chat_submits": chat_submits,
        "ages": ages,
        "requests": requests,
        "requests_malformed": requests_malformed,
        "read": sent,
        "refused": refused,
        "not_strict": not_strict,
    }


def main(argv):
    check = "--check" in argv
    paths = [a for a in argv if a != "--check"]
    if len(paths) != 1:
        print(__doc__)
        return 2
    text = json.dumps(build(os.path.dirname(os.path.abspath(paths[0]))), indent=2, ensure_ascii=True) + "\n"
    if check:
        with open(paths[0], encoding="utf-8") as f:
            if f.read() != text:
                print(f"{paths[0]} differs from what the script makes")
                return 1
        print(f"{paths[0]} matches")
        return 0
    with open(paths[0], "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {paths[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
