#!/usr/bin/env python3
"""Generates, or checks, the vectors of the owner's commands.

The contract is designs/protocol/atem-session-v1.md R9.19:

  atem-command-v1 = enc(["atem-command-v1", account, signer, host_id,
                         channel_id, kind, session_id, process_gen, run_id,
                         text])

signed by the signer's `auth_key` over its exact bytes, and the messages of
the feature `host.commands`. This script writes them down a second time, from
that text, with Python's standard library and the `cryptography` package only,
and no code of this repository:

- `enc`: a 4-byte big-endian length before every field, label first;
- P-256 ECDSA with SHA-256: the nonce of RFC 6979 §3.2 written here, the
  signature as 64-byte r||s with low S (what atem requires); Ed25519.

The device list is the credentials vectors' (credentials/device-list-v1.json)
and its members' keys are credentials-v1.json's `inputs.device_list`, both
beside the directory of the file this script writes. Before it writes
anything it reproduces a known answer the Rust code computed: the signature
of the credentials vectors' directory by `mgr-1`.

Every expectation is derived, not hand-typed: a strict reader of the
statement, the host's verifier, the app's builder, and a strict reader of each
message, each refusing in its fixed order. A case is refused unless its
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
FIELDS = ["account", "signer", "host_id", "channel_id", "kind", "session_id", "process_gen", "run_id", "text"]
MAX_STATEMENT_BYTES = 32 * 1024
MAX_TEXT_BYTES = 16 * 1024
MAX_SAFE_INTEGER = 2**53 - 1
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
SESSION_RE = re.compile(r"ses-[a-z2-7]{12}")
CHANNEL_RE = re.compile(r"[0-9a-f]{32}")
UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
DIRECTION = {*range(0x202A, 0x202F), *range(0x2066, 0x206A)}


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


def encode(fields):
    return enc([LABEL] + [fields[f] for f in FIELDS])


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


def check_text(text):
    if not text:
        raise invalid("text is empty")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise invalid("text is over 16 KiB")
    if has_control(text):
        raise invalid("text has a control character")
    if any(ord(c) in DIRECTION for c in text):
        raise invalid("text has a character that changes the reading direction")


def parse(statement):
    """The strict reader: the size, `enc`, the label, the ten fields, then
    each field in the statement's order."""
    if len(statement) > MAX_STATEMENT_BYTES:
        raise invalid("a command statement is at most 32 KiB")
    f = dec(statement)
    if not f or f[0] != LABEL.encode():
        raise invalid("unexpected label")
    if len(f) != 10:
        raise invalid("a command statement has 10 fields")
    out = {name: text_of(field) for name, field in zip(FIELDS, f[1:])}

    def rule(name, ok, why):
        if out[name] is None or not ok(out[name]):
            raise invalid(why)

    rule("account", bool, "account is empty or not UTF-8")
    rule("signer", ID_RE.fullmatch, "signer is outside the id rule")
    rule("host_id", ID_RE.fullmatch, "host_id is outside the id rule")
    rule("channel_id", CHANNEL_RE.fullmatch, "channel_id isn't 32 lowercase hex characters")
    rule("kind", lambda k: k in ("on", "run"), "kind isn't on or run")
    if out["kind"] == "on":
        for name in FIELDS[5:]:
            rule(name, lambda t: t == "", f"{name} isn't empty with on")
        return out
    rule("session_id", SESSION_RE.fullmatch, "session_id isn't a session id")
    rule("process_gen", UUID4_RE.fullmatch, "process_gen isn't a lowercase UUID v4")
    rule("run_id", UUID4_RE.fullmatch, "run_id isn't a lowercase UUID v4")
    rule("text", lambda _: True, "text isn't UTF-8")
    check_text(out["text"])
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
    the signature; the account, the host and the channel."""
    c = parse(statement)
    if lst["frozen"] or principal != {"kind": "native", "device_id": c["signer"]}:
        raise doesnt_fit()
    key = device_key(lst, c["signer"], c["kind"] == "on")
    if not verify(key["alg"], key["pub"], signature, statement):
        raise doesnt_fit()
    if (c["account"], c["host_id"], c["channel_id"]) != (lst["account"], host_id, channel_id):
        raise doesnt_fit()
    return c


def command_request(lst, fields):
    """The app's builder: the statement's bytes, refused as the host would
    refuse them, before the person is asked."""
    statement = encode(fields)
    c = parse(statement)
    if lst["frozen"] or c["account"] != lst["account"]:
        raise doesnt_fit()
    device_key(lst, c["signer"], c["kind"] == "on")
    return statement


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
    "channel_id, kind, session_id, process_gen, run_id, text]), signed over its exact bytes by the "
    "signer's auth_key: 64 bytes, for P-256 ECDSA over SHA-256 with low S (RFC 6979, so the p256 crate "
    "reproduces each signature byte for byte, while CryptoKit's are randomized). Statements and "
    "signatures are lowercase hex; within a message they are standard base64, as on the wire. The device "
    "list is credentials/device-list-v1.json "
    "(a frozen case carries its fork first); inputs.signers are its members' keys, as in "
    "credentials-v1.json, and one the list never held. statements: read and written exactly; a builder "
    "makes each on the list, and the host accepts each with its signature over the channel of its signer. "
    "parse_refused: refused by the reader, with why. requests_refused: what a builder refuses before the "
    "person is asked. verify_refused: what the host refuses, of the statement that came over the channel "
    "channel_id of principal to host_id. code and detail are the session error's. requests and "
    "requests_malformed: messages an app sends, read or refused by the host; read and refused: messages a "
    "host sends, read or refused by an app; why is the field that breaks its rule, fields for a missing or "
    "an unknown one, or the statement's own reason. Generated by scripts/gen-command-vectors.py, which "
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
        fields = {"account": lst["account"], "signer": signer, "host_id": HOST, "channel_id": CHANNEL, "kind": "on"}
        return dict(fields, session_id="", process_gen="", run_id="", text="") | changes

    def run(signer="mgr-1", **changes):
        return on(signer, kind="run", session_id=SES, process_gen=GEN, run_id=RUN, text="git status") | changes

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
        ("on_by_an_ed25519_manager", on("mgr-ed")),
        ("run", run()),
        ("run_by_a_device_without_manage", run("viewer-1", text="cargo test")),
        ("run_by_an_ed25519_device", run("mgr-ed")),
        ("run_of_many_lines", run(text="cd crates\n\tcargo test -- \"naïve 日本\" \U0001f680\n\n# \u200e done\n")),
        ("run_of_one_byte", run(text="w")),
        ("run_of_the_longest_text", run(text="x" * MAX_TEXT_BYTES)),
    ]:
        statement = command_request(lst, fields)
        signature = sign_as(fields["signer"], statement)
        principal = {"kind": "native", "device_id": fields["signer"]}
        assert verify_command(lst, principal, HOST, CHANNEL, statement, signature) == fields, name
        statements.append({"name": name, "fields": fields, "statement": statement.hex(), "signature": signature.hex()})

    good = encode(run())
    bidi = "text has a character that changes the reading direction"
    raw = lambda index, value: enc([LABEL] + [value if i == index else run()[f] for i, f in enumerate(FIELDS)])
    parse_refused = [
        {"name": name, "statement": statement.hex(), "why": derived(why, parse, statement)["detail"]}
        for name, statement, why in [
            ("over_32_kib", encode(run(text="x" * MAX_STATEMENT_BYTES)), "a command statement is at most 32 KiB"),
            ("cut_short", good[:-1], "truncated"),
            ("bytes_after_it", good + b"\x00\x00", "truncated"),
            ("nothing", b"", "unexpected label"),
            ("another_label", enc(["atem-host-lock-v1"] + [run()[f] for f in FIELDS]), "unexpected label"),
            ("nine_fields", enc([LABEL] + [run()[f] for f in FIELDS[:-1]]), "a command statement has 10 fields"),
            ("eleven_fields", good + enc([""]), "a command statement has 10 fields"),
            ("account_empty", encode(run(account="")), "account is empty or not UTF-8"),
            ("account_not_utf8", raw(0, b"\xff"), "account is empty or not UTF-8"),
            ("signer_with_a_space", encode(run(signer="mgr 1")), "signer is outside the id rule"),
            ("host_id_empty", encode(run(host_id="")), "host_id is outside the id rule"),
            ("channel_id_upper_case", encode(run(channel_id=CHANNEL.upper())), "channel_id isn't 32 lowercase hex characters"),
            ("channel_id_31_characters", encode(run(channel_id=CHANNEL[1:])), "channel_id isn't 32 lowercase hex characters"),
            ("kind_off", encode(on(kind="off")), "kind isn't on or run"),
            ("on_with_a_session", encode(on(session_id=SES)), "session_id isn't empty with on"),
            ("on_with_a_process_gen", encode(on(process_gen=GEN)), "process_gen isn't empty with on"),
            ("on_with_a_run_id", encode(on(run_id=RUN)), "run_id isn't empty with on"),
            ("on_with_a_text", encode(on(text="ls")), "text isn't empty with on"),
            ("run_without_a_session", encode(run(session_id="")), "session_id isn't a session id"),
            ("session_id_upper_case", encode(run(session_id="ses-AAAAAAAAAAAA")), "session_id isn't a session id"),
            ("process_gen_v1", encode(run(process_gen=V1)), "process_gen isn't a lowercase UUID v4"),
            ("run_id_upper_case", encode(run(run_id=RUN.upper())), "run_id isn't a lowercase UUID v4"),
            ("run_id_v1", encode(run(run_id=V1)), "run_id isn't a lowercase UUID v4"),
            ("text_not_utf8", raw(8, b"ls \xc3"), "text isn't UTF-8"),
            ("text_empty", encode(run(text="")), "text is empty"),
            ("text_over_16_kib", encode(run(text="x" * (MAX_TEXT_BYTES + 1))), "text is over 16 KiB"),
            *(
                (f"text_with_u{ord(c):04x}", encode(run(text=f"ls{c}-l")), "text has a control character")
                for c in "\x00\r\x1b\x7f\x85"
            ),
            *((f"text_with_u{c:04x}", encode(run(text=f"ls {chr(c)}-l")), bidi) for c in sorted(DIRECTION)),
            ("the_first_field_decides", encode(run(host_id="", text="")), "host_id is outside the id rule"),
        ]
    ]

    fit = "the signature doesn't fit"
    requests_refused = [
        {"name": name, "frozen": frozen, "fields": fields, **derived(detail, command_request, lists[frozen], fields)}
        for name, frozen, fields, detail in [
            ("text_that_changes_the_direction", False, run(text="ls \u202e"), bidi),
            ("text_empty", False, run(text=""), "text is empty"),
            ("another_account", False, run(account="acct-2"), fit),
            ("a_frozen_list", True, run(), fit),
            ("on_without_manage", False, on("viewer-1"), "needs manage"),
            ("a_removed_device", False, run("mgr-old"), "needs control"),
            ("a_service", False, run("svc-1"), "needs control"),
            ("a_device_the_list_never_held", False, on("mgr-new"), "needs control"),
        ]
    ]

    def native(device_id):
        return {"kind": "native", "device_id": device_id}

    verify_refused = []
    for name, detail, fields, how in [
        ("a_text_outside_the_rule", "text has a control character", run(text="ls\r"), {}),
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
        ("a_signature_of_63_bytes", fit, run(), {"signature": sign_as("mgr-1", good)[:63]}),
        ("no_signature", fit, run(), {"signature": b""}),
        ("another_account", fit, run(account="acct-2"), {}),
        ("another_host", fit, run(), {"host_id": "dev-2"}),
        ("another_channel", fit, run(), {"channel_id": CHANNEL[::-1]}),
    ]:
        statement = encode(fields)
        case = {
            "name": name,
            "frozen": how.get("frozen", False),
            "principal": how.get("principal", native(fields["signer"])),
            "host_id": how.get("host_id", HOST),
            "channel_id": how.get("channel_id", CHANNEL),
            "statement": statement.hex(),
        }
        signature = how["signature"] if "signature" in how else sign_as(fields["signer"], statement)
        args = lists[case["frozen"]], case["principal"], case["host_id"], case["channel_id"], statement, signature
        verify_refused.append({**case, "signature": signature.hex(), **derived(detail, verify_command, *args)})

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
            ("command_run_with_an_on", dict(start, **signed(on())), "the statement's kind isn't run"),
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
                    ("text_that_changes_the_direction", a_run(text="ls \u202e"), "text"),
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
        ],
        refused=True,
    )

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
        "requests_refused": requests_refused,
        "verify_refused": verify_refused,
        "requests": requests,
        "requests_malformed": requests_malformed,
        "read": sent,
        "refused": refused,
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
