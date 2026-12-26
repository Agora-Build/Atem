#!/usr/bin/env python3
"""Generates, or checks, the host lock statement's vectors.

The statement is designs/credentials.md "Unlock", the part "Lock by hand,
and the off switch":

  atem-host-lock-v1 = enc(["atem-host-lock-v1", account, signer, host_id,
                           u64(counter), locked, auto, u64(time)])

signed, and put on the wire, as a credential statement is. This script
writes it down a second time, from that text, with Python's standard
library and the `cryptography` package only (as scripts/gen-cred-vectors.py),
and no code of this repository:

- `enc`: a 4-byte big-endian length before every field, label first;
- P-256 ECDSA with SHA-256: the nonce of RFC 6979 §3.2 written here, the
  signature as 64-byte r||s with low S (what atem requires).

Before it writes anything it reproduces a known answer the Rust code
computed: the signature of the credentials vectors' directory by `mgr-1`
(credentials-v1.json), so its signing is the shared core's.

The device list is the credentials vectors' (credentials/device-list-v1.json,
read from the directory of the file this script writes), and the keys are
credentials-v1.json's `inputs.device_list`. A model of that list is built
here from its entries: who is a current manager with a P-256 `auth_key`,
who held `manage` at an earlier entry, which ids are hosts, and whether the
list is frozen (the fixture's `fork` carried to it).

Every expectation is derived, not hand-typed: a strict reader of the
statement, the manager's builder (it checks the host's previous statement
as a Station gave it, sets the counter and says which confirmation the
statement asks: none when no flag moves toward access against the previous
statement, the owner's fresh one when one does; with no previous statement
the host counts as `locked` clear and `auto` set; after a previous statement
whose signer isn't a current manager with a P-256 key, whose flags aren't
trusted, everything asks but `locked` set with `auto` clear), a Station's
verifier (`verify_host_lock`: a counter exactly one above the one it holds),
a custodian's (`verify_host_lock_for_custodian`: a counter not below the
highest it has seen) and the host's own (`verify_host_lock_for_host`, at
its committed head whatever the list's state), each refusing in its fixed
order. A case is refused unless its outcome is the one it was built for.

Usage:
  python3 -I scripts/gen-host-lock-vectors.py OUT.json          # write
  python3 -I scripts/gen-host-lock-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/credentials/host-lock-v1.json.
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


def u64(n):
    return n.to_bytes(8, "big")


def sha256(data):
    return hashlib.sha256(data).digest()


def hmac256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# P-256 ECDSA, RFC 6979 nonce (SHA-256; qlen = hlen = 256, so bits2int is a
# plain big-endian integer), low S. k*G comes from the package: the public
# key of the scalar k.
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
    if not 0 < s <= P256_N // 2:
        return False
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)
    try:
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def high_s(signature):
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_N - s).to_bytes(32, "big")


def ed25519_sign(seed, message):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


# ------------------------------------------------------- the statement

LABEL = "atem-host-lock-v1"
COUNTER_MAX = 2**53 - 1
MAX_STATEMENT_BYTES = 256 * 1024
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
RECOVERY_SIGNER = "recovery"

FROZEN = "the device list is frozen (a fork): it verifies nothing"
UNKNOWN = "the signer isn't in this host's committed device list"
NOT_MANAGER = "the signer isn't a current member holding manage"
NOT_P256 = "the signer's auth_key isn't P-256"
SIG_LENGTH = "a signature is 64 bytes"
SIG_BAD = "the signature doesn't verify with the signer's auth_key (low S)"
OTHER_ACCOUNT = "another account"
OTHER_HOST = "a lock statement for another host"
NO_KEY = "the device list records no auth_key for the signer"
PREVIOUS = "the previous statement: "
PREVIOUS_HOST = "the previous statement is another host's"
NO_NEXT = "the previous statement's counter is 2^53-1: no statement follows it"

# The refusal codes of each function, in the order it first makes them: the
# first check that fails decides the outcome. The builder judges its own
# signer first (through `signer_not_p256`), then the previous statement,
# whose signer it refuses with the same three signer codes.
ORDER = {
    "request": ["malformed", "list_frozen", "signer_unknown", "signer_not_manager", "signer_not_p256", "bad_signature", "mismatch", "counter_refused"],
    "verify": ["malformed", "list_frozen", "signer_unknown", "signer_not_manager", "signer_not_p256", "bad_signature", "mismatch", "counter_refused"],
    "verify_for_custodian": ["malformed", "list_frozen", "signer_unknown", "signer_not_manager", "signer_not_p256", "bad_signature", "mismatch", "counter_refused"],
    "verify_for_host": ["malformed", "signer_unknown", "signer_not_manager", "signer_not_p256", "bad_signature", "mismatch", "counter_refused"],
}


class Refused(Exception):
    """A refusal: its class (the code) and why."""

    def __init__(self, cls, reason):
        super().__init__(reason)
        self.cls = cls
        self.reason = reason


def flag(on):
    return b"\x01" if on else b"\x00"


def lock_statement(account, signer, host_id, counter, locked, auto, time):
    return enc([LABEL, account, signer, host_id, u64(counter), flag(locked), flag(auto), u64(time)])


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


def _counter(field, what):
    if len(field) != 8:
        raise Refused("malformed", f"{what} isn't 8 bytes")
    out = int.from_bytes(field, "big")
    if out == 0:
        raise Refused("malformed", f"{what} is 0")
    if out > COUNTER_MAX:
        raise Refused("malformed", f"{what} is above 2^53-1")
    return out


def _flag(field, what):
    if field not in (b"\x00", b"\x01"):
        raise Refused("malformed", f"{what} isn't one byte, 0x00 or 0x01")
    return field == b"\x01"


def _time(field, what):
    if len(field) != 8:
        raise Refused("malformed", f"{what} isn't 8 bytes")
    return int.from_bytes(field, "big")


def parse_lock(data):
    """The strict reader: the size, `enc`, the label, the eight fields, then
    each field in the statement's order."""
    if len(data) > MAX_STATEMENT_BYTES:
        raise Refused("malformed", "a statement is at most 256 KiB")
    f = dec(data)
    if not f or f[0] != LABEL.encode():
        raise Refused("malformed", "unexpected label")
    if len(f) != 8:
        raise Refused("malformed", f"a host lock has 8 fields, not {len(f)}")
    return {
        "account": _text(f[1], "account"),
        "signer": _id(f[2], "signer"),
        "host_id": _id(f[3], "host_id"),
        "counter": _counter(f[4], "counter"),
        "locked": _flag(f[5], "locked"),
        "auto": _flag(f[6], "auto"),
        "time": _time(f[7], "time"),
    }


# ----------------------------------------------------- the device list


def list_model(fixture, frozen):
    """What the verifiers read of the device list, from its entries: the
    members (kind, roles, key, whether removed), the ids that are hosts, and
    who held `manage` at some entry. Only the actions this list holds are
    modelled; another one stops the script."""
    members, hosts, managed = {}, set(), set()
    for entry in fixture["entries"]:
        body = entry["body"]
        action = body["action"]
        if action in ("genesis", "add"):
            m = body["member"]
            members[m["device_id"]] = {
                "kind": m["kind"],
                "roles": m["roles"],
                "alg": m["auth_key"]["alg"],
                "pub": unb64u(m["auth_key"]["pub"]),
                "removed": False,
            }
            if m["kind"] == "native" and "manage" in m["roles"]:
                managed.add(m["device_id"])
        elif action == "remove":
            members[body["device_id"]]["removed"] = True
        elif action == "add_host":
            hosts.add(body["host"]["host_id"])
        elif action == "remove_host":
            assert body["host_id"] in hosts
        else:
            raise SystemExit(f"the list model doesn't cover the action {action}")
    return {"account": fixture["account_id"], "members": members, "hosts": hosts, "managed": managed, "frozen": frozen}


def signer_key(lst, signer):
    """A credential statement's signer: a current native member holding
    `manage` whose `auth_key` is P-256, at the head of a list that isn't
    frozen."""
    if lst["frozen"]:
        raise Refused("list_frozen", FROZEN)
    return signer_key_at_head(lst, signer)


def signer_key_at_head(lst, signer):
    """The same at the list's committed head, whatever the list's state."""
    m = lst["members"].get(signer)
    if m is None:
        # In the list, but never a member: a host or the recovery key.
        if signer == RECOVERY_SIGNER or signer in lst["hosts"]:
            raise Refused("signer_not_manager", NOT_MANAGER)
        raise Refused("signer_unknown", UNKNOWN)
    if m["removed"] or m["kind"] != "native" or "manage" not in m["roles"]:
        raise Refused("signer_not_manager", NOT_MANAGER)
    if m["alg"] != "p256":
        raise Refused("signer_not_p256", NOT_P256)
    return m["pub"]


def takes_access_away(lock):
    return lock["locked"] or not lock["auto"]


def host_signer_key(lst, lock):
    """The host's own rule, at its committed head whatever the list's state
    (a frozen list too): a current manager, or, only for a statement with
    `locked` set or `auto` clear, a device that held `manage` at an earlier
    entry of the list (its key the one the list recorded)."""
    try:
        return signer_key_at_head(lst, lock["signer"])
    except Refused as refused:
        past = refused.cls == "signer_not_manager" and takes_access_away(lock) and lock["signer"] in lst["managed"]
        if not past:
            raise
    m = lst["members"][lock["signer"]]
    if m["alg"] != "p256":
        raise Refused("signer_not_p256", NOT_P256)
    return m["pub"]


def check_signature(key, statement, signature):
    if len(signature) != 64:
        raise Refused("bad_signature", SIG_LENGTH)
    if not p256_verify(key, signature, statement):
        raise Refused("bad_signature", SIG_BAD)


def check(lst, lock, statement, signature, key_of):
    """The one body of every check of a parsed statement: the signer's key
    as `key_of` judges the signer, the signature, then the account."""
    key = key_of(lst, lock)
    check_signature(key, statement, signature)
    if lock["account"] != lst["account"]:
        raise Refused("mismatch", OTHER_ACCOUNT)


def current_manager_key(lst, lock):
    return signer_key(lst, lock["signer"])


def verify_host_lock(lst, statement, signature, held):
    """A Station's: the parse, the signer's class, the signature, the
    account, then the counter, exactly one above the one it holds."""
    lock = parse_lock(statement)
    check(lst, lock, statement, signature, current_manager_key)
    if lock["counter"] != held + 1:
        raise Refused("counter_refused", f"counter {lock['counter']} isn't one above the held counter {held}")
    return lock


def verify_host_lock_for_custodian(lst, statement, signature, seen):
    """A custodian's: the same, but the counter isn't below the highest it
    has seen (the one it saw already is fine)."""
    lock = parse_lock(statement)
    check(lst, lock, statement, signature, current_manager_key)
    if lock["counter"] < seen:
        raise Refused("counter_refused", f"counter {lock['counter']} is below the highest seen counter {seen}")
    return lock


def verify_host_lock_for_host(lst, statement, signature, host_id, applied):
    """The host's own: the parse, the signer's class by the host's rule, the
    signature, the account, the host, then the counter, above the last one
    the host applied."""
    lock = parse_lock(statement)
    check(lst, lock, statement, signature, host_signer_key)
    if lock["host_id"] != host_id:
        raise Refused("mismatch", OTHER_HOST)
    if lock["counter"] <= applied:
        raise Refused("counter_refused", f"counter {lock['counter']} isn't above the last applied counter {applied}")
    return lock


def recorded_key(lst, lock):
    """The key the builder checks the host's previous statement with: its
    signer's if it is a current manager with a P-256 key, else the key the
    list recorded for it, whatever its standing since, which must be P-256.
    A signer the list recorded no `auth_key` for is refused as a verifier
    refuses it."""
    try:
        return current_manager_key(lst, lock)
    except Refused as refused:
        if refused.cls != "signer_not_manager":
            raise
    m = lst["members"].get(lock["signer"])
    if m is None:
        raise Refused("signer_not_manager", NO_KEY)
    if m["alg"] != "p256":
        raise Refused("signer_not_p256", NOT_P256)
    return m["pub"]


def request(lst, signer, host_id, locked, auto, time, previous):
    """A manager's builder: the statement to sign and which confirmation it
    asks. `previous` is the host's newest statement as a Station gave it,
    (statement, signature), or None."""
    if not ID_RE.fullmatch(host_id):
        raise Refused("malformed", "host_id is outside the id rule")
    before = parse_lock(previous[0]) if previous is not None else None
    signer_key(lst, signer)
    # With no previous statement the host counts as not locked by hand,
    # automatic unlock allowed.
    was_locked, was_auto, counter = False, True, 1
    if before is not None:
        try:
            check(lst, before, previous[0], previous[1], recorded_key)
        except Refused as refused:
            raise Refused(refused.cls, PREVIOUS + refused.reason) from None
        if before["host_id"] != host_id:
            raise Refused("mismatch", PREVIOUS_HOST)
        if before["counter"] >= COUNTER_MAX:
            raise Refused("counter_refused", NO_NEXT)
        _, cant_be_checked = outcome(current_manager_key, lst, before)
        # A previous statement that can't be checked: its flags aren't
        # trusted, so the host counts as locked by hand with automatic
        # unlock off, from which every other state is toward access.
        was_locked, was_auto = (True, False) if cant_be_checked else (before["locked"], before["auto"])
        counter = before["counter"] + 1
    toward_access = (was_locked and not locked) or (not was_auto and auto)
    return {
        "counter": counter,
        "confirmation": "fresh" if toward_access else "routine",
        "statement": lock_statement(lst["account"], signer, host_id, counter, locked, auto, time),
    }


def outcome(function, *args):
    try:
        return function(*args), None
    except Refused as refused:
        return None, refused


# --------------------------------------------------------- the vectors

HOST = "dev-1"
TIME = 1_800_000_050_000
ABOUT = (
    "The host lock statement (designs/credentials.md \"Unlock\", \"Lock by hand, and the off switch\"): "
    "atem-host-lock-v1 = enc([label, account, signer, host_id, u64(counter), locked, auto, u64(time)]), "
    "signed as a credential statement is (P-256 ECDSA over SHA-256 of its exact bytes by the signer's "
    "auth_key, 64-byte r||s with low S; RFC 6979, so the p256 crate reproduces each signature byte for "
    "byte, while CryptoKit's are randomized). Over the credentials vectors' device list "
    "(credentials/device-list-v1.json; `frozen` cases carry its `fork` first) and keys "
    "(credentials-v1.json's inputs.device_list, repeated in `inputs.signers`). Bytes are lowercase hex; "
    "counters and times are decimal strings. `statements` are read and written exactly; `parse_refused` "
    "are refused by the reader, so by every function that takes a statement; `requests` are the manager's "
    "builder, given the host's previous statement as a Station gave it (`previous`: its statement and "
    "signature, or null), which the builder checks itself (its counter, the confirmation it asks and the "
    "signature of its signer, or its refusal); `verify` is a Station's verifier with the counter it holds "
    "(the statement's counter exactly one above it); `verify_for_custodian` a custodian's with the highest "
    "counter it has seen (the statement's counter not below it); `verify_for_host` the host's own with its "
    "host id and the last counter it applied, at its committed head whatever the list's state (a frozen "
    "list too); `order` is each function's refusal codes in the order it first makes them (the builder "
    "judges its own signer, then the previous statement's with the same signer codes). Generated by "
    "scripts/gen-host-lock-vectors.py, which derives every expectation from the reader and rules written "
    "in it."
)


def build(directory):
    with open(os.path.join(directory, "device-list-v1.json"), encoding="utf-8") as f:
        fixture = json.load(f)
    with open(os.path.join(directory, "credentials-v1.json"), encoding="utf-8") as f:
        cred = json.load(f)

    # The keys, and the known answer: mgr-1's signature of the directory.
    secrets = {m["device_id"]: (m["alg"], bytes.fromhex(m["secret"]), bytes.fromhex(m["pub"])) for m in cred["inputs"]["device_list"]}
    absent = cred["inputs"]["absent_signer"]
    secrets[absent["device_id"]] = ("p256", bytes.fromhex(absent["p256_secret"]), p256_public(bytes.fromhex(absent["p256_secret"])))
    known = cred["directory"]
    assert p256_sign(secrets["mgr-1"][1], bytes.fromhex(known["statement"])).hex() == known["signature"], "RFC 6979"

    lst = list_model(fixture, False)
    frozen = list_model(fixture, True)
    account = lst["account"]
    assert account == cred["inputs"]["account"]
    for device_id, m in lst["members"].items():
        assert secrets[device_id][0] == m["alg"] and secrets[device_id][2] == m["pub"], device_id
    assert absent["device_id"] not in lst["members"] and HOST in lst["hosts"]
    lists = {False: lst, True: frozen}

    def sign_as(device_id, statement):
        alg, secret, _ = secrets.get(device_id, secrets["mgr-1"])
        return p256_sign(secret, statement) if alg == "p256" else ed25519_sign(secret, statement)

    def lock(signer="mgr-1", counter=1, locked=True, auto=True, account=account, host_id=HOST, time=TIME):
        return lock_statement(account, signer, host_id, counter, locked, auto, time)

    # The story of one host: locked by hand, automatic unlock switched off,
    # the lock cleared, automatic unlock allowed again, then signed again
    # with nothing changed.
    story = [
        ("a_first_lock", True, True),
        ("the_off_switch", True, False),
        ("a_clearing_one", False, False),
        ("automatic_unlock_allowed_again", False, True),
        ("nothing_changed", False, True),
    ]
    def signed(data, by=None, signature=None):
        """A statement as a Station serves it: with its signer's signature
        (or `by`'s, or `signature`)."""
        if signature is None:
            signature = sign_as(by or parse_or_none(data), data)
        return (data, signature)

    def parse_or_none(data):
        fields, _ = outcome(parse_lock, data)
        return fields["signer"] if fields else "mgr-1"

    chain, previous = [], None
    for name, locked, auto in story:
        made = request(lst, "mgr-1", HOST, locked, auto, TIME + len(chain), previous)
        chain.append((name, made))
        previous = signed(made["statement"])

    statements = []
    for name, data in [(name, made["statement"]) for name, made in chain] + [
        ("at_the_largest_counter", lock(counter=COUNTER_MAX)),
        ("time_0", lock(time=0)),
        ("the_largest_time", lock(time=2**64 - 1)),
        ("ids_of_128_bytes", lock(signer="s" * 128, host_id="h" * 128)),
        ("another_account", lock(account="acct-2")),
    ]:
        fields = parse_lock(data)
        assert lock_statement(**fields) == data, name
        statements.append(
            {
                "name": name,
                **{k: fields[k] for k in ("account", "signer", "host_id")},
                "counter": str(fields["counter"]),
                "locked": fields["locked"],
                "auto": fields["auto"],
                "time": str(fields["time"]),
                "statement": data.hex(),
            }
        )

    base = lock()
    f = dec(base)

    def fields_with(index, value):
        out = list(f)
        out[index] = value
        return enc(out)

    parse_refused = []
    for name, data, reason in [
        ("truncated", base[:-1], "truncated"),
        ("a_length_alone", base + b"\x00\x00", "truncated"),
        ("empty", b"", "unexpected label"),
        ("another_label", fields_with(0, b"atem-host-lock-v2"), "unexpected label"),
        ("a_credential_grants_label", fields_with(0, b"atem-cred-grant-v1"), "unexpected label"),
        ("seven_fields", enc(f[:7]), "a host lock has 8 fields, not 7"),
        ("nine_fields", enc(f + [b""]), "a host lock has 8 fields, not 9"),
        ("account_not_utf8", fields_with(1, b"\xff"), "account is not UTF-8"),
        ("account_empty", fields_with(1, b""), "account is empty"),
        ("signer_outside_the_id_rule", fields_with(2, b"mgr 1"), "signer is outside the id rule"),
        ("signer_empty", fields_with(2, b""), "signer is empty"),
        ("signer_of_129_bytes", fields_with(2, b"s" * 129), "signer is outside the id rule"),
        ("host_id_outside_the_id_rule", fields_with(3, b"dev/1"), "host_id is outside the id rule"),
        ("host_id_empty", fields_with(3, b""), "host_id is empty"),
        ("counter_of_4_bytes", fields_with(4, b"\x00\x00\x00\x01"), "counter isn't 8 bytes"),
        ("counter_0", fields_with(4, u64(0)), "counter is 0"),
        ("counter_above_the_largest_counter", fields_with(4, u64(COUNTER_MAX + 1)), "counter is above 2^53-1"),
        ("locked_empty", fields_with(5, b""), "locked isn't one byte, 0x00 or 0x01"),
        ("locked_2", fields_with(5, b"\x02"), "locked isn't one byte, 0x00 or 0x01"),
        ("locked_of_two_bytes", fields_with(5, b"\x00\x01"), "locked isn't one byte, 0x00 or 0x01"),
        ("locked_as_text", fields_with(5, b"1"), "locked isn't one byte, 0x00 or 0x01"),
        ("auto_empty", fields_with(6, b""), "auto isn't one byte, 0x00 or 0x01"),
        ("auto_255", fields_with(6, b"\xff"), "auto isn't one byte, 0x00 or 0x01"),
        ("auto_of_two_bytes", fields_with(6, b"\x01\x01"), "auto isn't one byte, 0x00 or 0x01"),
        ("time_of_4_bytes", fields_with(7, b"\x00\x00\x00\x01"), "time isn't 8 bytes"),
        ("time_empty", fields_with(7, b""), "time isn't 8 bytes"),
        # The first field that fails decides, in the statement's order.
        ("signer_and_counter", fields_with(4, u64(0)).replace(b"mgr-1", b"mgr 1"), "signer is outside the id rule"),
        ("counter_and_locked", enc(f[:4] + [u64(0), b"\x02"] + f[6:]), "counter is 0"),
    ]:
        _, refused = outcome(parse_lock, data)
        assert refused and (refused.cls, refused.reason) == ("malformed", reason), (name, refused)
        parse_refused.append({"name": name, "statement": data.hex(), "class": "malformed", "reason": reason})

    def expect(result, refused, cls):
        assert (refused.cls if refused else None) == cls, (cls, refused)
        return {"class": refused.cls, "reason": refused.reason} if refused else result

    seven = enc(dec(lock(signer="mgr-new"))[:7])
    other_key = lambda data: sign_as("viewer-1", data)

    # The builder: the confirmation of every pair of a previous state and a
    # next one, then its refusals.
    requests = []
    states = [(False, True), (True, True), (False, False), (True, False)]
    words = {(False, True): "open", (True, True): "locked", (False, False): "off", (True, False): "locked_and_off"}

    def request_case(name, cls, signer="mgr-1", host_id=HOST, locked=True, auto=True, time=TIME, previous=None, is_frozen=False):
        made, refused = outcome(request, lists[is_frozen], signer, host_id, locked, auto, time, previous)
        if made:
            made = {
                "confirmation": made["confirmation"],
                "counter": str(made["counter"]),
                "statement": made["statement"].hex(),
                "signature": sign_as(signer, made["statement"]).hex(),
            }
        requests.append(
            {
                "name": name,
                "signer": signer,
                "host_id": host_id,
                "locked": locked,
                "auto": auto,
                "time": str(time),
                "previous": {"statement": previous[0].hex(), "signature": previous[1].hex()} if previous is not None else None,
                "frozen": is_frozen,
                "expect": expect(made, refused, cls),
            }
        )
        return requests[-1]["expect"]

    # 1. No previous statement, and a previous statement that verifies (by
    #    a current manager): the confirmation is decided against its flags.
    for name, made in chain:
        fields = parse_lock(made["statement"])
        before = signed(chain[fields["counter"] - 2][1]["statement"]) if fields["counter"] > 1 else None
        got = request_case(name, None, locked=fields["locked"], auto=fields["auto"], time=fields["time"], previous=before)
        assert got["statement"] == made["statement"].hex()
    assert [r["expect"]["confirmation"] for r in requests] == ["routine", "routine", "fresh", "fresh", "routine"]
    for locked, auto in states:
        got = request_case(f"no_previous_statement_to_{words[(locked, auto)]}", None, locked=locked, auto=auto)
        assert got["counter"] == "1" and got["confirmation"] == "routine"
    for was in states:
        before = signed(lock(counter=7, locked=was[0], auto=was[1]))
        for locked, auto in states:
            got = request_case(f"{words[was]}_to_{words[(locked, auto)]}", None, locked=locked, auto=auto, previous=before)
            toward_access = (was[0] and not locked) or (not was[1] and auto)
            assert got["counter"] == "8" and got["confirmation"] == ("fresh" if toward_access else "routine")
    # 2. A previous statement that can't be checked: its signature verifies
    #    under the key the list recorded for its signer, who isn't a current
    #    manager. Whatever its flags say, everything asks but `locked` set
    #    with `auto` clear; the counter is still one above it.
    for was in states:
        before = signed(lock(signer="mgr-old", counter=7, locked=was[0], auto=was[1]))
        for locked, auto in states:
            got = request_case(f"by_a_removed_manager_{words[was]}_to_{words[(locked, auto)]}", None, locked=locked, auto=auto, previous=before)
            assert got["counter"] == "8" and got["confirmation"] == ("routine" if (locked, auto) == (True, False) else "fresh")
    for name, by in [("a_member_without_manage", "viewer-1"), ("a_service", "svc-1")]:
        for locked, auto in [(False, True), (True, False)]:
            got = request_case(f"by_{name}_open_to_{words[(locked, auto)]}", None, locked=locked, auto=auto, previous=signed(lock(signer=by, counter=3, locked=False, auto=True)))
            assert got["counter"] == "4" and got["confirmation"] == ("routine" if (locked, auto) == (True, False) else "fresh")
    request_case("a_previous_statement_just_below_the_largest_counter", None, previous=signed(lock(counter=COUNTER_MAX - 1)))
    got = request_case("by_a_removed_manager_just_below_the_largest_counter", None, locked=True, auto=False, previous=signed(lock(signer="mgr-old", counter=COUNTER_MAX - 1)))
    assert got["counter"] == str(COUNTER_MAX) and got["confirmation"] == "routine"
    request_case("a_host_the_list_doesnt_hold", None, host_id="dev-9")
    # 3. The refusals. A forged previous statement: its flags changed, so
    #    its signature no longer matches.
    first = chain[0][1]["statement"]
    forged = lock(counter=1, locked=False, auto=True, time=TIME)
    assert parse_lock(first) == {**parse_lock(forged), "locked": True}
    forged_past = (lock(signer="mgr-old", counter=3, locked=False), sign_as("mgr-old", lock(signer="mgr-old", counter=3, locked=True)))
    garbage = bytes(range(64))
    for name, cls, kwargs in [
        ("a_host_id_outside_the_id_rule", "malformed", {"host_id": "dev/1"}),
        ("a_previous_statement_that_doesnt_read", "malformed", {"previous": signed(base[:-1])}),
        ("a_frozen_list", "list_frozen", {"is_frozen": True}),
        ("an_absent_signer", "signer_unknown", {"signer": "mgr-new"}),
        ("a_removed_manager", "signer_not_manager", {"signer": "mgr-old"}),
        ("a_member_without_manage", "signer_not_manager", {"signer": "viewer-1"}),
        ("a_service", "signer_not_manager", {"signer": "svc-1"}),
        ("a_host", "signer_not_manager", {"signer": "dev-1"}),
        ("the_recovery_key", "signer_not_manager", {"signer": RECOVERY_SIGNER}),
        ("an_ed25519_manager", "signer_not_p256", {"signer": "mgr-ed"}),
        ("a_previous_statement_by_an_absent_signer", "signer_unknown", {"previous": signed(lock(signer="mgr-new"))}),
        ("a_previous_statement_by_a_host", "signer_not_manager", {"previous": signed(lock(signer="dev-1"))}),
        ("a_previous_statement_by_a_removed_host", "signer_not_manager", {"previous": signed(lock(signer="host-old"))}),
        ("a_previous_statement_by_the_recovery_key", "signer_not_manager", {"previous": signed(lock(signer=RECOVERY_SIGNER))}),
        ("a_previous_statement_by_an_ed25519_manager", "signer_not_p256", {"previous": signed(lock(signer="mgr-ed"))}),
        ("a_forged_previous_statement", "bad_signature", {"previous": signed(forged, signature=sign_as("mgr-1", first))}),
        ("a_forged_previous_statement_of_a_removed_manager", "bad_signature", {"previous": forged_past}),
        ("a_previous_statement_signed_by_another_key", "bad_signature", {"previous": signed(base, by="viewer-1")}),
        ("a_removed_managers_previous_statement_signed_by_a_current_one", "bad_signature", {"previous": signed(lock(signer="mgr-old"), by="mgr-1")}),
        ("a_previous_statement_with_a_signature_with_high_s", "bad_signature", {"previous": signed(base, signature=high_s(sign_as("mgr-1", base)))}),
        ("a_previous_statement_with_a_signature_of_63_bytes", "bad_signature", {"previous": signed(base, signature=sign_as("mgr-1", base)[:63])}),
        ("a_previous_statement_with_no_signature", "bad_signature", {"previous": signed(base, signature=b"")}),
        ("a_previous_statement_of_another_account", "mismatch", {"previous": signed(lock(account="acct-2"))}),
        ("a_removed_managers_previous_statement_of_another_account", "mismatch", {"previous": signed(lock(signer="mgr-old", account="acct-2"))}),
        ("a_previous_statement_of_another_host", "mismatch", {"previous": signed(lock(host_id="host-old"))}),
        ("a_previous_statement_at_the_largest_counter", "counter_refused", {"previous": signed(lock(counter=COUNTER_MAX))}),
        ("a_removed_managers_previous_statement_at_the_largest_counter", "counter_refused", {"previous": signed(lock(signer="mgr-old", counter=COUNTER_MAX))}),
        # The order: the first check that fails decides.
        ("a_bad_host_id_and_a_bad_previous_statement", "malformed", {"host_id": "dev/1", "previous": signed(base[:-1])}),
        ("a_bad_host_id_and_an_absent_signer", "malformed", {"host_id": "dev/1", "signer": "mgr-new"}),
        ("a_bad_previous_statement_and_a_frozen_list", "malformed", {"previous": signed(base[:-1]), "is_frozen": True}),
        ("a_frozen_list_and_an_absent_signer", "list_frozen", {"signer": "mgr-new", "is_frozen": True}),
        ("a_frozen_list_and_a_forged_previous_statement", "list_frozen", {"previous": signed(base, signature=garbage), "is_frozen": True}),
        ("an_absent_signer_and_a_previous_statement_by_a_host", "signer_unknown", {"signer": "mgr-new", "previous": signed(lock(signer="dev-1"))}),
        ("a_removed_manager_and_a_forged_previous_statement", "signer_not_manager", {"signer": "mgr-old", "previous": signed(base, signature=garbage)}),
        ("an_ed25519_manager_and_another_account", "signer_not_p256", {"signer": "mgr-ed", "previous": signed(lock(account="acct-2"))}),
        ("a_previous_statement_by_an_absent_signer_with_a_bad_signature", "signer_unknown", {"previous": signed(lock(signer="mgr-new"), signature=garbage)}),
        ("a_previous_statement_by_a_host_of_another_account", "signer_not_manager", {"previous": signed(lock(signer="dev-1", account="acct-2"))}),
        ("a_previous_statement_by_an_ed25519_manager_with_a_bad_signature", "signer_not_p256", {"previous": signed(lock(signer="mgr-ed"), signature=garbage)}),
        ("a_forged_previous_statement_of_another_account", "bad_signature", {"previous": signed(lock(account="acct-2"), signature=garbage)}),
        ("another_account_and_another_host", "mismatch", {"previous": signed(lock(account="acct-2", host_id="host-old"))}),
        ("another_host_at_the_largest_counter", "mismatch", {"previous": signed(lock(host_id="host-old", counter=COUNTER_MAX))}),
    ]:
        request_case(name, cls, **kwargs)
    by_name = {c["name"]: c["expect"] for c in requests}
    for name, reason in [
        ("a_bad_host_id_and_a_bad_previous_statement", "host_id is outside the id rule"),
        ("an_absent_signer", UNKNOWN),
        ("an_absent_signer_and_a_previous_statement_by_a_host", UNKNOWN),
        ("a_previous_statement_by_an_absent_signer", PREVIOUS + UNKNOWN),
        ("a_previous_statement_by_a_host", PREVIOUS + NO_KEY),
        ("a_previous_statement_by_an_ed25519_manager", PREVIOUS + NOT_P256),
        ("a_forged_previous_statement", PREVIOUS + SIG_BAD),
        ("a_forged_previous_statement_of_a_removed_manager", PREVIOUS + SIG_BAD),
        ("a_previous_statement_with_a_signature_of_63_bytes", PREVIOUS + SIG_LENGTH),
        ("another_account_and_another_host", PREVIOUS + OTHER_ACCOUNT),
        ("another_host_at_the_largest_counter", PREVIOUS_HOST),
        ("a_previous_statement_at_the_largest_counter", NO_NEXT),
    ]:
        assert by_name[name]["reason"] == reason, (name, by_name[name])

    # The refusals a Station and a custodian share: every check before the
    # counter, each with the counter rule satisfied (a first statement,
    # nothing held or seen), and the order between them.
    before_the_counter = [
        ("truncated", "malformed", base[:-1], {}),
        ("locked_2", "malformed", fields_with(5, b"\x02"), {}),
        ("a_frozen_list", "list_frozen", base, {"is_frozen": True}),
        ("an_absent_signer", "signer_unknown", lock(signer="mgr-new"), {}),
        ("a_removed_manager", "signer_not_manager", lock(signer="mgr-old"), {}),
        ("a_removed_manager_switching_off", "signer_not_manager", lock(signer="mgr-old", locked=False, auto=False), {}),
        ("a_member_without_manage", "signer_not_manager", lock(signer="viewer-1"), {}),
        ("a_service", "signer_not_manager", lock(signer="svc-1"), {}),
        ("a_host", "signer_not_manager", lock(signer="dev-1"), {}),
        ("a_removed_host", "signer_not_manager", lock(signer="host-old"), {}),
        ("the_recovery_key", "signer_not_manager", lock(signer=RECOVERY_SIGNER), {}),
        ("an_ed25519_manager", "signer_not_p256", lock(signer="mgr-ed"), {}),
        ("a_signature_with_high_s", "bad_signature", base, {"signature": high_s(sign_as("mgr-1", base))}),
        ("a_signature_by_another_key", "bad_signature", base, {"signature": other_key(base)}),
        ("a_signature_of_63_bytes", "bad_signature", base, {"signature": sign_as("mgr-1", base)[:63]}),
        ("a_signature_of_another_statement", "bad_signature", base, {"signature": sign_as("mgr-1", lock(locked=False))}),
        ("another_account", "mismatch", lock(account="acct-2"), {}),
        # The order: the first check that fails decides.
        ("seven_fields_by_an_absent_signer", "malformed", seven, {}),
        ("truncated_on_a_frozen_list", "malformed", base[:-1], {"is_frozen": True}),
        ("an_absent_signer_on_a_frozen_list", "list_frozen", lock(signer="mgr-new"), {"is_frozen": True}),
        ("an_absent_signer_with_a_bad_signature", "signer_unknown", lock(signer="mgr-new"), {"signature": other_key(base)}),
        ("a_removed_manager_with_a_bad_signature", "signer_not_manager", lock(signer="mgr-old"), {"signature": other_key(base)}),
        ("an_ed25519_manager_with_a_bad_signature", "signer_not_p256", lock(signer="mgr-ed"), {"signature": other_key(base)}),
        ("an_absent_signer_for_another_account", "signer_unknown", lock(signer="mgr-new", account="acct-2"), {}),
        ("another_account_with_a_bad_signature", "bad_signature", lock(account="acct-2"), {"signature": other_key(base)}),
    ]

    # A Station's verifier.
    verify = []

    def verify_case(name, cls, data, held, signature=None, is_frozen=False):
        signature = sign_as(parse_or_none(data), data) if signature is None else signature
        got, refused = outcome(verify_host_lock, lists[is_frozen], data, signature, held)
        verify.append(
            {
                "name": name,
                "statement": data.hex(),
                "signature": signature.hex(),
                "held_counter": str(held),
                "frozen": is_frozen,
                "expect": expect({"accepted": True}, refused, cls),
            }
        )

    for name, made in chain:
        verify_case(name, None, made["statement"], parse_lock(made["statement"])["counter"] - 1)
    verify_case("at_the_largest_counter", None, lock(counter=COUNTER_MAX), COUNTER_MAX - 1)
    verify_case("for_a_host_the_list_doesnt_hold", None, lock(host_id="dev-9"), 0)
    verify_case("for_a_removed_host", None, lock(host_id="host-old"), 0)
    for name, cls, data, kwargs in before_the_counter:
        verify_case(name, cls, data, 0, **kwargs)
    for name, cls, data, held, kwargs in [
        ("the_held_counter_again", "counter_refused", lock(counter=3), 3, {}),
        ("two_above_the_held_counter", "counter_refused", lock(counter=3), 1, {}),
        ("below_the_held_counter", "counter_refused", lock(counter=3), 9, {}),
        ("the_first_statement_at_counter_2", "counter_refused", lock(counter=2), 0, {}),
        ("held_at_the_largest_u64", "counter_refused", lock(counter=1), 2**64 - 1, {}),
        # The order: the first check that fails decides.
        ("a_bad_signature_at_a_wrong_counter", "bad_signature", lock(counter=3), 0, {"signature": other_key(base)}),
        ("another_account_at_a_wrong_counter", "mismatch", lock(account="acct-2", counter=3), 0, {}),
    ]:
        verify_case(name, cls, data, held, **kwargs)

    # A custodian's verifier, reading the host's statement from a Station.
    for_custodian = []

    def custodian_case(name, cls, data, seen, signature=None, is_frozen=False):
        signature = sign_as(parse_or_none(data), data) if signature is None else signature
        got, refused = outcome(verify_host_lock_for_custodian, lists[is_frozen], data, signature, seen)
        for_custodian.append(
            {
                "name": name,
                "statement": data.hex(),
                "signature": signature.hex(),
                "highest_seen": str(seen),
                "frozen": is_frozen,
                "expect": expect({"accepted": True}, refused, cls),
            }
        )

    for name, made in chain:
        # Read in turn: each is above the one seen before it.
        custodian_case(name, None, made["statement"], parse_lock(made["statement"])["counter"] - 1)
    for name, cls, data, seen in [
        # The statement this custodian saw already, read again.
        ("the_highest_seen_again", None, lock(counter=3), 3),
        ("several_above_the_highest_seen", None, lock(counter=9, locked=False), 2),
        ("none_seen_at_counter_5", None, lock(counter=5), 0),
        ("at_the_largest_counter_seen_already", None, lock(counter=COUNTER_MAX), COUNTER_MAX),
        ("for_a_host_the_list_doesnt_hold", None, lock(host_id="dev-9"), 0),
        ("for_a_removed_host", None, lock(host_id="host-old"), 0),
    ]:
        custodian_case(name, cls, data, seen)
    for name, cls, data, kwargs in before_the_counter:
        custodian_case(name, cls, data, 0, **kwargs)
    for name, cls, data, seen, kwargs in [
        ("one_below_the_highest_seen", "counter_refused", lock(counter=3), 4, {}),
        ("far_below_the_highest_seen", "counter_refused", lock(counter=3), 9, {}),
        ("the_first_statement_after_a_later_one", "counter_refused", lock(counter=1), 2, {}),
        ("seen_at_the_largest_u64", "counter_refused", lock(counter=COUNTER_MAX), 2**64 - 1, {}),
        # The order: the first check that fails decides.
        ("a_bad_signature_below_the_highest_seen", "bad_signature", lock(counter=3), 9, {"signature": other_key(base)}),
        ("another_account_below_the_highest_seen", "mismatch", lock(account="acct-2", counter=3), 9, {}),
    ]:
        custodian_case(name, cls, data, seen, **kwargs)
    # A statement a Station refuses for its counter and a custodian takes,
    # and the reverse never: what a Station takes, a custodian that saw the
    # one before it takes.
    station = {c["name"]: c["expect"] for c in verify}
    custodian = {c["name"]: c["expect"] for c in for_custodian}
    assert station["the_held_counter_again"]["class"] == "counter_refused" and custodian["the_highest_seen_again"] == {"accepted": True}
    for name, _ in chain:
        assert station[name] == custodian[name] == {"accepted": True}

    # The host's own verifier, on dev-1.
    for_host = []

    def host_case(name, cls, data, applied, signature=None, host_id=HOST, is_frozen=False):
        signature = sign_as(parse_or_none(data), data) if signature is None else signature
        got, refused = outcome(verify_host_lock_for_host, lists[is_frozen], data, signature, host_id, applied)
        for_host.append(
            {
                "name": name,
                "statement": data.hex(),
                "signature": signature.hex(),
                "host_id": host_id,
                "applied_counter": str(applied),
                "frozen": is_frozen,
                "expect": expect({"accepted": True}, refused, cls),
            }
        )

    for name, made in chain:
        host_case(name, None, made["statement"], parse_lock(made["statement"])["counter"] - 1)
    for name, cls, data, applied, kwargs in [
        ("several_above_the_applied_counter", None, lock(counter=9, locked=False), 2, {}),
        ("at_the_largest_counter", None, lock(counter=COUNTER_MAX), 0, {}),
        # One that only takes access away, by a device that was a manager.
        ("a_lock_by_a_removed_manager", None, lock(signer="mgr-old", locked=True, auto=True), 0, {}),
        ("the_off_switch_by_a_removed_manager", None, lock(signer="mgr-old", locked=False, auto=False), 0, {}),
        ("a_lock_and_the_off_switch_by_a_removed_manager", None, lock(signer="mgr-old", locked=True, auto=False), 0, {}),
        ("truncated", "malformed", base[:-1], 0, {}),
        ("auto_255", "malformed", fields_with(6, b"\xff"), 0, {}),
        # A frozen list: the host judges at its committed head all the same,
        # by the signer's standing there only.
        ("a_lock_on_a_frozen_list", None, base, 0, {"is_frozen": True}),
        ("a_clearing_one_on_a_frozen_list", None, lock(counter=4, locked=False, auto=True), 3, {"is_frozen": True}),
        ("a_lock_by_a_removed_manager_on_a_frozen_list", None, lock(signer="mgr-old"), 0, {"is_frozen": True}),
        ("a_clearing_one_by_a_removed_manager_on_a_frozen_list", "signer_not_manager", lock(signer="mgr-old", locked=False, auto=True), 0, {"is_frozen": True}),
        ("a_lock_by_a_member_never_a_manager_on_a_frozen_list", "signer_not_manager", lock(signer="viewer-1"), 0, {"is_frozen": True}),
        ("a_lock_by_an_ed25519_manager_on_a_frozen_list", "signer_not_p256", lock(signer="mgr-ed"), 0, {"is_frozen": True}),
        ("a_signature_by_another_key_on_a_frozen_list", "bad_signature", base, 0, {"signature": other_key(base), "is_frozen": True}),
        ("another_host_on_a_frozen_list", "mismatch", lock(host_id="host-old"), 0, {"is_frozen": True}),
        ("the_applied_counter_again_on_a_frozen_list", "counter_refused", lock(counter=3), 3, {"is_frozen": True}),
        ("an_absent_signer", "signer_unknown", lock(signer="mgr-new"), 0, {}),
        ("a_clearing_one_by_a_removed_manager", "signer_not_manager", lock(signer="mgr-old", locked=False, auto=True), 0, {}),
        ("a_lock_by_a_member_never_a_manager", "signer_not_manager", lock(signer="viewer-1"), 0, {}),
        ("a_lock_by_a_service", "signer_not_manager", lock(signer="svc-1"), 0, {}),
        ("a_lock_by_a_host", "signer_not_manager", lock(signer="dev-1"), 0, {}),
        ("a_lock_by_a_removed_host", "signer_not_manager", lock(signer="host-old"), 0, {}),
        ("a_lock_by_the_recovery_key", "signer_not_manager", lock(signer=RECOVERY_SIGNER), 0, {}),
        ("a_lock_by_an_ed25519_manager", "signer_not_p256", lock(signer="mgr-ed"), 0, {}),
        ("a_signature_with_high_s", "bad_signature", base, 0, {"signature": high_s(sign_as("mgr-1", base))}),
        ("a_signature_by_another_key", "bad_signature", base, 0, {"signature": other_key(base)}),
        ("a_signature_of_63_bytes", "bad_signature", base, 0, {"signature": sign_as("mgr-1", base)[:63]}),
        ("a_removed_managers_lock_signed_by_another_key", "bad_signature", lock(signer="mgr-old"), 0, {"signature": sign_as("mgr-1", lock(signer="mgr-old"))}),
        ("another_account", "mismatch", lock(account="acct-2"), 0, {}),
        ("another_host", "mismatch", lock(host_id="host-old"), 0, {}),
        ("the_statement_of_this_host_on_another", "mismatch", base, 0, {"host_id": "host-old"}),
        ("the_applied_counter_again", "counter_refused", lock(counter=3), 3, {}),
        ("below_the_applied_counter", "counter_refused", lock(counter=3), 9, {}),
        ("a_removed_managers_lock_at_the_applied_counter", "counter_refused", lock(signer="mgr-old", counter=3), 3, {}),
        # The order: the first check that fails decides.
        ("seven_fields_by_an_absent_signer", "malformed", seven, 0, {}),
        ("truncated_on_a_frozen_list", "malformed", base[:-1], 0, {"is_frozen": True}),
        ("an_absent_signer_on_a_frozen_list", "signer_unknown", lock(signer="mgr-new"), 0, {"is_frozen": True}),
        ("an_absent_signer_with_a_bad_signature", "signer_unknown", lock(signer="mgr-new"), 0, {"signature": other_key(base)}),
        ("a_clearing_one_by_a_removed_manager_with_a_bad_signature", "signer_not_manager", lock(signer="mgr-old", locked=False), 0, {"signature": other_key(base)}),
        ("an_ed25519_manager_with_a_bad_signature", "signer_not_p256", lock(signer="mgr-ed"), 0, {"signature": other_key(base)}),
        ("another_account_with_a_bad_signature", "bad_signature", lock(account="acct-2"), 0, {"signature": other_key(base)}),
        ("another_account_and_another_host", "mismatch", lock(account="acct-2", host_id="host-old"), 0, {}),
        ("another_host_at_the_applied_counter", "mismatch", lock(host_id="host-old", counter=3), 3, {}),
    ]:
        host_case(name, cls, data, applied, **kwargs)
    by_name = {c["name"]: c["expect"] for c in for_host}
    assert by_name["another_account_and_another_host"]["reason"] == OTHER_ACCOUNT
    assert by_name["another_host_at_the_applied_counter"]["reason"] == OTHER_HOST

    # Every code of each order is made by a case, and no other; a name
    # is one case's.
    for cases in (statements, parse_refused, requests, verify, for_custodian, for_host):
        assert len({c["name"] for c in cases}) == len(cases)
    for name, cases in (("request", requests), ("verify", verify), ("verify_for_custodian", for_custodian), ("verify_for_host", for_host)):
        made = {c["expect"]["class"] for c in cases if "class" in c["expect"]}
        assert made == set(ORDER[name]), (name, made)
        assert any("class" not in c["expect"] for c in cases), name

    standing = {"mgr-1": "a current manager, P-256", "mgr-ed": "a current manager, Ed25519", "viewer-1": "a current member, never a manager", "mgr-old": "a manager at seq 4, removed at seq 6", "svc-1": "a service", "mgr-new": "absent from the list"}
    return {
        "schema": "atem-host-lock-vectors-v1",
        "about": ABOUT,
        "inputs": {
            "account": account,
            "device_list": "credentials/device-list-v1.json",
            "host_id": HOST,
            "time": str(TIME),
            "counter_max": str(COUNTER_MAX),
            "signers": [
                {"device_id": device_id, "alg": secrets[device_id][0], "secret": secrets[device_id][1].hex(), "pub": secrets[device_id][2].hex(), "standing": text}
                for device_id, text in standing.items()
            ],
        },
        "statements": statements,
        "parse_refused": parse_refused,
        "requests": requests,
        "verify": verify,
        "verify_for_custodian": for_custodian,
        "verify_for_host": for_host,
        "order": ORDER,
    }


def main(argv):
    check = "--check" in argv
    paths = [a for a in argv if a != "--check"]
    if len(paths) != 1:
        print(__doc__)
        return 2
    text = json.dumps(build(os.path.dirname(os.path.abspath(paths[0]))), indent=2, ensure_ascii=False) + "\n"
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
