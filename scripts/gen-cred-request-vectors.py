#!/usr/bin/env python3
"""Generates, or checks, the vectors of credential requests, an unlock's
`ask`, automatic unlock and a host's lock state.

They are designs/credentials.md "Requests", "Lock states" and "Unlock". This
script writes them down a second time, from that text, with Python's standard
library and the `cryptography` package only, and nothing of the Rust code. What
other generators already wrote down is theirs, loaded from beside this script:
the keys, signatures and the custody copy with its checks
(gen-custody-vectors.py), a reference and a repo key (gen-cred-vectors.py),
the host lock statement and a custodian's check of it
(gen-host-lock-vectors.py).

The device list is the credentials vectors' (credentials/device-list-v1.json,
read from the directory of the file this script writes) with four hosts added
here by `mgr-1`, one of each kind of machine and one with none (`entries`).
The managers' keys are host-lock-v1.json's.

Every expectation is derived, not hand-typed: each reader and check is
written here in the contract's order, and a case is refused unless its
outcome is the one it was built for.

- `requests`: an access request's body, as text; an accepted one is its own
  canonical JSON.
- `messages`: the four `host.creds` requests (`to` `host`) and three of
  their answers (`to` `client`); the fourth answer is `unlock_pending`.
- `asks`: an `unlock_pending` with each form of `ask`.
- `machine_proofs`: a custodian's check of each kind, with what the host
  signs and its key's own signature (its S as the key gave it).
- `auto`: automatic unlock: the `unlock_pending`, the copy, the evidence (a
  `lock` of null is the Station's answer that it has none).
- `states`: a `cred` state, as text.

A refusal's `reason` is the reader's, in the shared core's words.

Usage:
  python3 -I scripts/gen-cred-request-vectors.py OUT.json          # write
  python3 -I scripts/gen-cred-request-vectors.py --check OUT.json  # compare

The vectors' file is designs/protocol/fixtures/credentials/cred-requests-v1.json.
"""

import base64
import importlib.util
import json
import os
import re
import sys
import unicodedata


def beside(name):
    """The generator `name`, loaded from this script's directory."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


custody = beside("gen-custody-vectors.py")
cred = beside("gen-cred-vectors.py")
host_lock = beside("gen-host-lock-vectors.py")
jcs, enc, sha256 = custody.jcs, custody.enc, custody.sha256

MAX_SAFE = 2**53 - 1
UUID4 = cred.UUID4_RE
SESSION = re.compile(r"ses-[a-z2-7]{12}")
DEVICE = custody.ID_RE
HEX64 = custody.HEX64_RE


class Refused(Exception):
    def __init__(self, reason, code="malformed"):
        super().__init__(reason)
        self.reason = reason
        self.code = code


def b64(raw):
    return base64.b64encode(raw).decode()


def unb64(text, most):
    """Standard base64 with canonical padding, at most `most` bytes."""
    if not isinstance(text, str):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    return raw if b64(raw) == text and len(raw) <= most else None


def whole(value, low=0):
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= MAX_SAFE


def matches(rule, value):
    return isinstance(value, str) and rule.fullmatch(value) is not None


# ------------------------------------------------------- an access request

LIFETIME_MS = 86_400_000
REQUIRED = ["request_id", "ref", "why", "created_at", "expires_at"]
OPTIONAL = ["session_id", "group_id", "repo"]
SHAPE = "a request has exactly the members of the table, each its type"


def why_ok(text):
    """1 to 256 bytes, not blank, no control or format character (nor a line
    or paragraph separator)."""
    return (
        1 <= len(text.encode()) <= 256
        and any(c not in cred.WHITE_SPACE for c in text)
        and not any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in text)
    )


def ref_ok(text):
    """A reference but the list's, or a service; an App ID is a name."""
    try:
        return cred.reference(text) in ("value", "connection")
    except cred.Refused:
        return cred.SERVICE_RE.fullmatch(text) is not None


def read_request(o):
    if not isinstance(o, dict) or not set(REQUIRED) <= set(o) <= set(REQUIRED + OPTIONAL):
        raise Refused(SHAPE)
    for key, value in o.items():
        if not (whole(value) if key.endswith("_at") else isinstance(value, str)):
            raise Refused(SHAPE)
    for ok, reason in [
        (matches(UUID4, o["request_id"]), "a request_id is a lowercase UUID v4"),
        (ref_ok(o["ref"]), "a request's ref is a reference, a service or an App ID"),
        (why_ok(o["why"]), "why is 1 to 256 bytes, not blank, with no control or format character"),
        ("session_id" not in o or matches(SESSION, o["session_id"]), "a request's session_id isn't a session id"),
        ("group_id" not in o or matches(UUID4, o["group_id"]), "a request's group_id is a lowercase UUID v4"),
        ("repo" not in o or cred.repo_key_ok(o["repo"]), "a request's repo isn't a repo key"),
        (o["expires_at"] == o["created_at"] + LIFETIME_MS, "a request's expires_at is its created_at + 24 hours"),
    ]:
        if not ok:
            raise Refused(reason)


# ------------------------------------------------------------ the messages

ANSWERS = ["session", "repo", "group", "host", "global", "denied"]


def message(op, **fields):
    return {"type": "session", "data": {"v": 1, "op": op, **fields}}


def data_of(m, reason):
    if not isinstance(m, dict) or set(m) != {"type", "data"} or m["type"] != "session" or not isinstance(m["data"], dict):
        raise Refused(reason)
    return m["data"]


def exactly(data, op, fields):
    return set(data) == {"v", "op", *fields} and data["v"] == 1 and data["v"] is not True and data["op"] == op


def read_to_host(m):
    """One of the four requests."""
    data = data_of(m, "not a host.creds message")
    fields = {"cred_requests": ["id"], "cred_answer": ["id", "request_id", "answer"], "host_lock": ["id", "lock"], "unlock_begin": ["id"]}
    op = data.get("op")
    if op not in fields:
        raise Refused("not a host.creds message")
    ok = exactly(data, op, fields[op]) and matches(UUID4, data["id"])
    if ok and op == "cred_answer":
        ok = matches(UUID4, data["request_id"]) and data["answer"] in ANSWERS
    if ok and op == "host_lock":
        lock = data["lock"]
        ok = isinstance(lock, dict) and set(lock) == {"statement", "signature"} and all(unb64(v, 1024) is not None for v in lock.values())
    if not ok:
        raise Refused(f"not {'an' if op == 'unlock_begin' else 'a'} {op} message")


def read_ids(data, *names):
    for name in names:
        if not matches(UUID4, data[name]):
            raise Refused(name)


def read_to_client(m):
    """One of three answers; `unlock_pending` is `read_pending`'s."""
    data = data_of(m, "not a session message")
    op = data.get("op")
    fields = {
        "cred_requests_result": ["id", "re", "requests"],
        "cred_answer_result": ["id", "re", "request_id", "outcome"],
        "host_lock_result": ["id", "re", "counter"],
    }[op]
    if not exactly(data, op, fields):
        raise Refused("fields")
    read_ids(data, "id")
    if op == "cred_requests_result":
        requests = data["requests"]
        if not isinstance(requests, list) or len(requests) > 64:
            raise Refused("requests")
        for request in requests:
            try:
                read_request(request)
            except Refused:
                raise Refused("requests") from None
        read_ids(data, "re")
        if [r["created_at"] for r in requests] != sorted(r["created_at"] for r in requests):
            raise Refused("requests")
    elif op == "cred_answer_result":
        read_ids(data, "re", "request_id")
        if data["outcome"] not in ("recorded", "ended"):
            raise Refused("outcome")
    else:
        read_ids(data, "re")
        if not whole(data["counter"], 1):
            raise Refused("counter")


# ----------------------------------------------- `ask` and the machine proof

PROOF_LABEL = "atem-machine-proof-v1"
HARDWARE = ("secure_enclave", "tpm2")


def read_machine(m):
    if not isinstance(m, dict) or len(m) != 2:
        raise Refused("machine")
    if m.get("kind") in HARDWARE:
        sig = unb64(m.get("sig"), 64)
        ok = sig is not None and len(sig) == 64
    else:
        ok = m.get("kind") == "fingerprint" and matches(HEX64, m.get("value"))
    if not ok:
        raise Refused("machine")


def read_ask(ask):
    if not isinstance(ask, dict) or not set(ask) <= {"by", "session_id", "machine"}:
        raise Refused("ask")
    if ask.get("by") not in ("auto", "person", "session"):
        raise Refused("by")
    if ("session_id" in ask) != (ask["by"] == "session"):
        raise Refused("session_id")
    if "machine" in ask:
        read_machine(ask["machine"])
    if "session_id" in ask and not matches(SESSION, ask["session_id"]):
        raise Refused("session_id")


def read_pending(m):
    data = data_of(m, "not a session message")
    if not exactly(data, "unlock_pending", ["id", "re", "unlock_id", "request", "signature", "ask"]):
        raise Refused("fields")
    read_ids(data, "id", "re", "unlock_id")
    read_ask(data["ask"])


def proof_input(account, host_id, request_hash):
    return enc([PROOF_LABEL, account, host_id, request_hash])


NOT_CURRENT = "the host isn't current in the device list"
NO_MACHINE = "the host registered no machine when it was paired"
OTHER_KIND = "the machine proof is of another kind than the host registered"
BAD_PROOF = "the machine proof doesn't verify with the key the host registered"
OTHER_PRINT = "the machine's fingerprint isn't the one the host registered"


def check_proof(world, host_id, request_hash, proof):
    """Against the `machine` of the host's newest `add_host`."""
    if world.state.host_tenure(host_id) is None:
        raise Refused(NOT_CURRENT, "host_not_current")
    machine = world.machines.get(host_id)
    if machine is None:
        raise Refused(NO_MACHINE, "no_machine")
    if machine["kind"] != proof["kind"]:
        raise Refused(OTHER_KIND, "other_kind")
    if machine["kind"] == "fingerprint":
        if machine["value"] != proof["value"]:
            raise Refused(OTHER_PRINT, "other_fingerprint")
        return
    public = custody.b64u_decode(machine["key"]["pub"])
    if not custody.p256_verify(public, base64.b64decode(proof["sig"]), proof_input(world.account, host_id, request_hash)):
        raise Refused(BAD_PROOF, "bad_signature")


# ------------------------------------------------------- automatic unlock


def check_auto(world, custodian, pending, held, now, evidence):
    """Checks 1 to 6 of a custodian's (gen-custody-vectors.py's, which in the
    mode `stale` never refuse a copy's age), then the five conditions. Gives
    the first that failed and why, or None."""
    data = pending["data"]
    statement, ask = base64.b64decode(data["request"]), data["ask"]
    seen = {"body": held["body"]} if held is not None else None
    custody.check_request(world.state, custodian, seen, statement, base64.b64decode(data["signature"]), now, "stale")
    host_id = custody.dec(statement)[2].decode()
    # 1.
    if ask["by"] != "auto":
        return 1, f"the host didn't ask by itself (ask.by is {ask['by']})"
    if not evidence["own_channel"]:
        return 1, "the request didn't come over this custodian's own channel to the host"
    # 2.
    lock, highest = evidence["lock"], int(evidence["highest_seen"])
    if lock is None:
        if highest != 0:
            return 2, f"the Station has no lock statement for the host, and this custodian has seen counter {highest}"
    else:
        try:
            read = host_lock.verify_host_lock_for_custodian(world.managers, lock["statement"], lock["signature"], highest)
        except host_lock.Refused as refused:
            return 2, f"the lock statement can't be checked: {refused.reason}"
        if read["host_id"] != host_id:
            return 2, "the lock statement is another host's"
        if read["locked"]:
            return 2, "the host is locked by hand"
        if not read["auto"]:
            return 2, "automatic unlock is switched off for the host"
    # 3.
    if not evidence["same_network"]:
        return 3, "the host's link isn't from the network of its last unlock"
    if not evidence["only_link"]:
        return 3, "another link claims to be this host"
    # 4.
    if "machine" not in ask:
        return 4, "the unlock carries no machine proof"
    try:
        check_proof(world, host_id, sha256(statement), ask["machine"])
    except Refused as refused:
        return 4, refused.reason
    # 5.
    age = now - held["body"]["created_at"]
    if age > custody.W_MS:
        return 5, f"the copy was made {age} ms before the custodian's clock, more than W: only the stale-key confirmation releases it"
    return None


# ------------------------------------------------------- the lock state

MAX_STATE_BYTES = 16 * 1024


def read_default(d):
    if not isinstance(d, dict) or not {"service", "ref"} <= set(d) or len(d) > 3 or not set(d) <= {"service", "ref", "group_id", "session_id"}:
        return False
    if not all(isinstance(v, str) for v in d.values()) or cred.SERVICE_RE.fullmatch(d["service"]) is None:
        return False
    try:
        kind = cred.reference(d["ref"])
    except cred.Refused:
        return False
    if kind not in ("value", "connection"):
        return False
    # A connection is of the service; which one a named value is of, only the
    # list of names says.
    if kind == "connection" and cred.ascii_lower(d["ref"].split(":", 1)[0]) != cred.ascii_lower(d["service"]):
        return False
    return ("group_id" not in d or matches(UUID4, d["group_id"])) and ("session_id" not in d or matches(SESSION, d["session_id"]))


def read_tools(t):
    return (
        isinstance(t, dict)
        and set(t) == {"version", "missing"}
        and whole(t["version"])
        and isinstance(t["missing"], list)
        and all(isinstance(x, str) and re.fullmatch(r"[a-z0-9-]{1,32}", x) for x in t["missing"])
        and len(set(t["missing"])) == len(t["missing"])
    )


def read_state(s):
    members = {"state", "since", "cause", "by", "sessions", "lock", "defaults", "tools"}
    if not isinstance(s, dict) or not set(s) <= members:
        raise Refused("cred")
    if s.get("state") not in ("locked", "unlocked", "session"):
        raise Refused("state")
    sessions = s.get("sessions")
    if ("sessions" in s) != (s["state"] == "session"):
        raise Refused("sessions")
    if "sessions" in s and not (isinstance(sessions, list) and all(isinstance(x, str) for x in sessions)):
        raise Refused("sessions")
    if not whole(s.get("since")):
        raise Refused("since")
    if s.get("cause") not in ("start", "command", "manager", "session_end", "removed", "grant"):
        raise Refused("cause")
    if "by" in s and not isinstance(s["by"], str):
        raise Refused("by")
    if not whole(s.get("lock")):
        raise Refused("lock")
    defaults = s.get("defaults")
    if not isinstance(defaults, list) or not all(isinstance(d, dict) for d in defaults):
        raise Refused("defaults")
    if sessions is not None and not (sessions and sessions == sorted(set(sessions)) and all(SESSION.fullmatch(x) for x in sessions)):
        raise Refused("sessions")
    if (s["cause"] == "grant") != (s["state"] != "locked"):
        raise Refused("cause")
    if "by" in s and not (s["cause"] in ("manager", "grant") and DEVICE.fullmatch(s["by"])):
        raise Refused("by")
    if not all(read_default(d) for d in defaults):
        raise Refused("defaults")
    order = [(cred.ascii_lower(d["service"]).encode(), (d.get("group_id") or d.get("session_id") or "").encode()) for d in defaults]
    if order != sorted(set(order)):
        raise Refused("defaults")
    # A host that doesn't send its tools yet has none.
    if "tools" in s and not read_tools(s["tools"]):
        raise Refused("tools")
    if len(jcs(s).encode()) > MAX_STATE_BYTES:
        raise Refused("size")


# ------------------------------------------------------------- the world

HOSTS = ["host-enclave", "host-tpm", "host-print", "host-bare"]
SECRETS = {"enclave": b"\x71" * 32, "tpm": b"\x72" * 32}
PRINT = sha256(b"the machine of host-print").hex()
UNLOCK_AUTH = b"\x91" * 32
STORAGE_KEY = b"\x3c" * 32
KID = "5c6d7e8f"
E_PUB = custody.x_public(b"\xaa" * 32)


class World:
    """The device list with this script's hosts, as the checks read it."""

    def __init__(self, directory):
        def load(name):
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                return json.load(f)

        fixture = load("device-list-v1.json")
        signers = {s["device_id"]: s for s in load("host-lock-v1.json")["inputs"]["signers"]}
        self.account, self.now = fixture["account_id"], fixture["now"]["wall_ms"]
        self.secrets = {name: bytes.fromhex(s["secret"]) for name, s in signers.items()}
        self.machines = {
            "host-enclave": {"kind": "secure_enclave", "key": self.key("enclave")},
            "host-tpm": {"kind": "tpm2", "key": self.key("tpm")},
            "host-print": {"kind": "fingerprint", "value": PRINT},
        }
        chain, self.added = list(fixture["entries"]), []
        for at, host_id in enumerate(HOSTS):
            host = {
                "host_id": host_id,
                "host_key": {"alg": "ed25519", "pub": custody.b64u(custody.ed_public(bytes([0x80 + at]) * 32))},
                "host_trust_gen": 1,
            }
            if host_id in self.machines:
                host["machine"] = self.machines[host_id]
            seq = len(chain) + 1
            body = {
                "type": "atem-membership-entry",
                "v": 1,
                "account_id": self.account,
                "genesis_hash": fixture["genesis_hash"],
                "seq": seq,
                "prev_hash": sha256(enc([custody.ENTRY_HASH, jcs(chain[-1]["body"])])).hex(),
                "action": "add_host",
                "host": host,
                "signer": "mgr-1",
                "signed_at": self.now - 1_000 + seq,
            }
            sig = custody.p256_sign(self.secrets["mgr-1"], enc([custody.ENTRY_LABEL, jcs(body)]))
            entry = {"body": body, "sig": custody.b64u(sig)}
            chain.append(entry)
            self.added.append(entry)
        # Both models of the list: gen-custody-vectors.py's replay verifies
        # every link and signature.
        items = [
            {"entry": e, "jcs": jcs(e["body"]), "entry_hash": sha256(enc([custody.ENTRY_HASH, jcs(e["body"])])).hex(), "label": str(at)}
            for at, e in enumerate(chain, 1)
        ]
        self.state = custody.replay(fixture["genesis_hash"], items)[len(chain)]
        self.managers = host_lock.list_model({"account_id": self.account, "entries": chain}, False)

    def key(self, name):
        return {"alg": "p256", "pub": custody.b64u(custody.p256_public(SECRETS[name]))}

    def copy(self, name, created_at, epoch=1):
        """`mgr-1`'s custody copy of `host-tpm`'s storage key."""
        custodian = self.state.members["mgr-1"]
        body = {
            "type": "atem-custody",
            "v": 1,
            "account_id": self.account,
            "genesis_hash": self.state.genesis,
            "host_id": "host-tpm",
            "host_trust_gen": 1,
            "unlock_auth_pub": custody.b64u(custody.ed_public(UNLOCK_AUTH)),
            "custodian": {"device_id": "mgr-1", "enc_kid": custody.enc_kid(custodian["enc"])},
            "epoch": epoch,
            "storage_kid": KID,
            "key_check": custody.key_check(self.account, "host-tpm", 1, epoch, KID, STORAGE_KEY).hex(),
            "created_at": created_at,
            "signed_at_head": self.state.head(),
        }
        encapped, ct = custody.hpke_seal(custodian["enc"], custody.seal_info(body), STORAGE_KEY, custody.fixed_ikm(f"cred-requests {name}"))
        body["sealed_hash"] = custody.sealed_hash(encapped, ct).hex()
        sig = custody.ed_sign(bytes([0x80 + HOSTS.index("host-tpm")]) * 32, custody.signing_input(body))
        wire = {"body": body, "sig": custody.b64u(sig), "enc": custody.b64u(encapped), "ct": custody.b64u(ct)}
        custody.check_signed(self.state, wire)
        return wire

    def request(self, **changes):
        """`host-tpm`'s unlock request at the custodian's clock."""
        fields = {"account": self.account, "device_id": "host-tpm", "e_pub": E_PUB, "time": self.now // 1000, "kid": KID, **changes}
        statement = custody.unlock_request(**fields)
        return statement, custody.ed_sign(UNLOCK_AUTH, statement)

    def lock(self, signer="mgr-1", host_id="host-tpm", counter=4, locked=False, auto=True):
        statement = host_lock.lock_statement(self.account, signer, host_id, counter, locked, auto, self.now - 10_000)
        return {"statement": statement, "signature": host_lock.p256_sign(self.secrets[signer], statement)}

    def proof(self, kind, key, host_id, request_hash):
        """The proof a machine's key gives, and the key's own signature: with
        a high S, which the host's builder normalizes."""
        sig = custody.p256_sign(SECRETS[key], proof_input(self.account, host_id, request_hash))
        return {"kind": kind, "sig": b64(sig)}, custody.high_s(sig)


# ------------------------------------------------------------- the cases

ID = "aaaaaaaa-0000-4000-8000-0000000000e1"
RE = "aaaaaaaa-0000-4000-8000-0000000000e2"
UNLOCK = "aaaaaaaa-0000-4000-8000-0000000000e3"
REQUEST_ID = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3"
OTHER_ID = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a"
GROUP = "9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e"
UUID_V5 = "6ba7b810-9dad-51d1-80b4-00c04fd430c8"
SES_A, SES_B = "ses-abcdefgh2345", "ses-bcdefghi3456"
APP_ID = "0123456789abcdef0123456789abcdef"


def text_of(value):
    """A case's text: `jcs`, with the `null` the custody objects never hold
    (every member name here is ASCII)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def but(value, *drop, **changes):
    """A copy of an object without `drop`, with `changes`."""
    return {**{k: v for k, v in value.items() if k not in drop}, **changes}


def judged(name, value, read, refused_for):
    """One case of a reader: `refused_for` the reason it was built for."""
    try:
        read(value)
        got = None
    except Refused as refused:
        got = refused.reason
    assert got == refused_for, (name, got)
    return {"name": name, "json": text_of(value), "expect": {"accepted": True} if got is None else {"refused": got}}


def request_cases(now):
    full = {
        "request_id": REQUEST_ID,
        "ref": "FISH_AUDIO_DEMO_KEY",
        "why": "Run the audio test",
        "session_id": SES_A,
        "group_id": GROUP,
        "repo": "github.com/agora-build/atem",
        "created_at": now - 60_000,
        "expires_at": now - 60_000 + LIFETIME_MS,
    }
    terminal = but(full, *OPTIONAL)
    rid, ref, why, session, group, repo, expires = [
        "a request_id is a lowercase UUID v4",
        "a request's ref is a reference, a service or an App ID",
        "why is 1 to 256 bytes, not blank, with no control or format character",
        "a request's session_id isn't a session id",
        "a request's group_id is a lowercase UUID v4",
        "a request's repo isn't a repo key",
        "a request's expires_at is its created_at + 24 hours",
    ]
    cases = [
        ("from_a_session", full, None),
        ("from_a_terminal", terminal, None),
        ("a_session_with_no_group", but(full, "group_id", "repo"), None),
        ("a_group_and_a_repo_with_no_session", but(full, "session_id"), None),
        ("a_connection", but(terminal, ref="Agora:Playground"), None),
        ("a_service", but(terminal, ref="Fish Audio"), None),
        ("an_app_id", but(terminal, ref=APP_ID), None),
        ("a_why_of_256_bytes", but(terminal, why="é" * 128), None),
        ("a_why_in_another_script", but(terminal, why="运行音频测试 🚀"), None),
        ("not_an_object", [full], SHAPE),
        ("another_member", but(full, host_id="dev-1"), SHAPE),
        *[(f"no_{key}", but(full, key), SHAPE) for key in REQUIRED],
        ("a_null_session_id", but(full, session_id=None), SHAPE),
        ("a_null_group_id", but(full, group_id=None), SHAPE),
        ("a_null_repo", but(full, repo=None), SHAPE),
        ("a_ref_that_is_a_number", but(full, ref=7), SHAPE),
        ("times_as_strings", but(full, created_at="1", expires_at="86400001"), SHAPE),
        ("a_negative_time", but(full, created_at=-1, expires_at=LIFETIME_MS - 1), SHAPE),
        ("a_request_id_of_version_5", but(full, request_id=UUID_V5), rid),
        ("an_uppercase_request_id", but(full, request_id=REQUEST_ID.upper()), rid),
        ("the_list_of_names", but(full, ref="Atem.Names"), ref),
        ("an_empty_ref", but(full, ref=""), ref),
        ("a_connection_with_no_name", but(full, ref="Agora:"), ref),
        ("a_ref_with_a_slash", but(full, ref="fish/audio"), ref),
        ("an_empty_why", but(full, why=""), why),
        ("a_blank_why", but(full, why=" \u3000"), why),
        ("a_why_of_257_bytes", but(full, why="x" * 257), why),
        ("a_why_of_two_lines", but(full, why="Run\nthe test"), why),
        ("a_why_with_a_bidi_override", but(full, why="Run \u202etset"), why),
        ("a_why_with_a_line_separator", but(full, why="Run\u2028the test"), why),
        ("another_session_id", but(full, session_id="ses-1"), session),
        ("a_group_id_of_version_5", but(full, group_id=UUID_V5), group),
        ("a_repo_url", but(full, repo="https://github.com/agora-build/atem"), repo),
        ("a_repo_in_capitals", but(full, repo="github.com/Agora-Build/atem"), repo),
        ("a_folder", but(full, repo="local:/home/dev/atem"), repo),
        ("an_expiry_one_ms_early", but(full, expires_at=full["expires_at"] - 1), expires),
        ("an_expiry_one_ms_late", but(full, expires_at=full["expires_at"] + 1), expires),
        # The rules in the table's order: the first one broken decides.
        ("a_bad_shape_and_a_bad_id", but(full, "why", request_id=""), SHAPE),
        ("a_bad_id_and_a_bad_ref", but(full, request_id="", ref=""), rid),
        ("a_bad_ref_and_a_bad_why", but(full, ref="", why=""), ref),
        ("a_bad_why_and_a_bad_session", but(full, why="", session_id=""), why),
        ("a_bad_session_and_a_bad_group", but(full, session_id="", group_id=""), session),
        ("a_bad_group_and_a_bad_repo", but(full, group_id="", repo=""), group),
        ("a_bad_repo_and_a_bad_expiry", but(full, repo="", expires_at=0), repo),
    ]
    return full, terminal, [judged(name, value, read_request, why_not) for name, value, why_not in cases]


def message_cases(world, full, terminal):
    lock = world.lock()
    wire = {"statement": b64(lock["statement"]), "signature": b64(lock["signature"])}
    ask_requests = message("cred_requests", id=ID)
    answer = message("cred_answer", id=ID, request_id=REQUEST_ID, answer="session")
    lock_it = message("host_lock", id=ID, lock=wire)
    begin = message("unlock_begin", id=ID)
    older = but(terminal, request_id=OTHER_ID, created_at=full["created_at"] - 1, expires_at=full["expires_at"] - 1)
    listed = message("cred_requests_result", id=ID, re=RE, requests=[older, full])
    recorded = message("cred_answer_result", id=ID, re=RE, request_id=REQUEST_ID, outcome="recorded")
    applied = message("host_lock_result", id=ID, re=RE, counter=4)

    def data(m, *drop, **changes):
        return {"type": m["type"], "data": but(m["data"], *drop, **changes)}

    to_host = [
        ("the_open_requests", ask_requests, None),
        *[(f"an_answer_{a}", data(answer, answer=a), None) for a in ANSWERS],
        ("a_lock_statement", lock_it, None),
        ("an_unlock_begun", begin, None),
        ("another_type", {**ask_requests, "type": "agentChat"}, "not a host.creds message"),
        ("another_op", data(ask_requests, op="unlock_get"), "not a host.creds message"),
        ("an_answers_op", listed, "not a host.creds message"),
        ("requests_of_another_version", data(ask_requests, v=2), "not a cred_requests message"),
        ("requests_with_no_id", data(ask_requests, "id"), "not a cred_requests message"),
        ("requests_with_an_id_of_version_5", data(ask_requests, id=UUID_V5), "not a cred_requests message"),
        ("requests_of_one_group", data(ask_requests, group_id=GROUP), "not a cred_requests message"),
        ("another_answer", data(answer, answer="approved"), "not a cred_answer message"),
        ("an_answer_to_nothing", data(answer, "request_id"), "not a cred_answer message"),
        ("an_answer_to_a_request_id_of_version_5", data(answer, request_id=UUID_V5), "not a cred_answer message"),
        ("a_lock_with_no_signature", data(lock_it, lock=but(wire, "signature")), "not a host_lock message"),
        ("a_lock_with_a_counter_beside_it", data(lock_it, lock=but(wire, counter=4)), "not a host_lock message"),
        ("a_lock_in_hex", data(lock_it, lock=but(wire, signature=lock["signature"].hex()[:-1])), "not a host_lock message"),
        ("an_unlock_begun_for_a_session", data(begin, session_id=SES_A), "not an unlock_begin message"),
    ]
    to_client = [
        ("no_open_request", data(listed, requests=[]), None),
        ("two_requests_oldest_first", listed, None),
        ("two_requests_of_the_same_time", data(listed, requests=[full, but(full, request_id=OTHER_ID)]), None),
        ("recorded", recorded, None),
        ("ended", data(recorded, outcome="ended"), None),
        ("a_lock_applied", applied, None),
        ("the_highest_counter_json_carries", data(applied, counter=MAX_SAFE), None),
        ("a_result_with_no_requests", data(listed, "requests"), "fields"),
        ("a_result_with_another_member", data(listed, more=True), "fields"),
        ("a_result_with_an_id_of_version_5", data(listed, id=UUID_V5), "id"),
        ("a_result_to_a_re_of_version_5", data(listed, re=UUID_V5), "re"),
        ("requests_newest_first", data(listed, requests=[full, older]), "requests"),
        ("requests_that_are_an_object", data(listed, requests={}), "requests"),
        ("a_request_outside_its_rules", data(listed, requests=[but(full, why="")]), "requests"),
        ("another_outcome", data(recorded, outcome="applied"), "outcome"),
        ("an_outcome_for_no_request", data(recorded, "request_id"), "fields"),
        ("an_outcome_for_a_request_id_of_version_5", data(recorded, request_id=UUID_V5), "request_id"),
        ("a_counter_of_0", data(applied, counter=0), "counter"),
        ("a_counter_as_a_string", data(applied, counter="4"), "counter"),
    ]
    cases = []
    for to, read, built in (("host", read_to_host, to_host), ("client", read_to_client, to_client)):
        for name, value, why_not in built:
            cases.append({"to": to, "op": value["data"]["op"], **judged(name, value, read, why_not)})
    return cases


def pending_message(statement, signature, ask):
    return message("unlock_pending", id=ID, re=RE, unlock_id=UNLOCK, request=b64(statement), signature=b64(signature), ask=ask)


def ask_cases(world):
    statement, signature = world.request()
    tpm, _ = world.proof("tpm2", "tpm", "host-tpm", sha256(statement))
    enclave = {**tpm, "kind": "secure_enclave"}
    fingerprint = {"kind": "fingerprint", "value": PRINT}
    session = {"by": "session", "session_id": SES_A}
    cases = [
        ("auto_with_a_tpm2_proof", {"by": "auto", "machine": tpm}, None),
        ("auto_with_a_secure_enclave_proof", {"by": "auto", "machine": enclave}, None),
        ("auto_with_a_fingerprint", {"by": "auto", "machine": fingerprint}, None),
        ("auto_with_no_proof", {"by": "auto"}, None),
        ("a_person", {"by": "person"}, None),
        ("a_person_with_a_proof", {"by": "person", "machine": tpm}, None),
        ("a_session", session, None),
        ("a_session_with_a_proof", {**session, "machine": tpm}, None),
        ("not_an_object", "auto", "ask"),
        ("another_member", {"by": "person", "host_id": "host-tpm"}, "ask"),
        ("no_by", {}, "by"),
        ("another_by", {"by": "manager"}, "by"),
        ("a_session_with_no_id", {"by": "session"}, "session_id"),
        ("a_person_with_a_session_id", {**session, "by": "person"}, "session_id"),
        ("auto_with_a_session_id", {**session, "by": "auto"}, "session_id"),
        ("another_session_id", {"by": "session", "session_id": "ses-1"}, "session_id"),
        ("a_why", {"by": "person", "why": "Deploy the demo"}, "ask"),
        ("a_null_machine", {"by": "auto", "machine": None}, "machine"),
        ("another_kind", {"by": "auto", "machine": {**tpm, "kind": "tpm"}}, "machine"),
        ("a_hardware_kind_with_a_value", {"by": "auto", "machine": {**fingerprint, "kind": "tpm2"}}, "machine"),
        ("a_fingerprint_with_a_sig", {"by": "auto", "machine": {**tpm, "kind": "fingerprint"}}, "machine"),
        ("a_proof_with_both", {"by": "auto", "machine": {**tpm, "value": PRINT}}, "machine"),
        ("a_sig_of_63_bytes", {"by": "auto", "machine": {**tpm, "sig": b64(base64.b64decode(tpm["sig"])[:63])}}, "machine"),
        ("a_fingerprint_in_capitals", {"by": "auto", "machine": {**fingerprint, "value": PRINT.upper()}}, "machine"),
    ]
    return [judged(name, pending_message(statement, signature, ask), read_pending, why_not) for name, ask, why_not in cases]


def proof_cases(world):
    hashed, another = sha256(world.request()[0]), sha256(b"another request")
    print_ = {"kind": "fingerprint", "value": PRINT}

    def by(kind, key, host_id, request_hash=hashed):
        return host_id, request_hash, *world.proof(kind, key, host_id, request_hash)

    enclave, tpm = by("secure_enclave", "enclave", "host-enclave"), by("tpm2", "tpm", "host-tpm")
    high = {"kind": "tpm2", "sig": b64(tpm[3])}
    cases = [
        ("a_secure_enclave_proof", enclave, None),
        ("a_tpm2_proof", tpm, None),
        ("a_fingerprint", ("host-print", hashed, print_, None), None),
        ("a_host_never_added", by("tpm2", "tpm", "host-none"), "host_not_current"),
        ("a_removed_host", by("tpm2", "tpm", "host-old"), "host_not_current"),
        ("a_host_with_no_machine", by("tpm2", "tpm", "host-bare"), "no_machine"),
        ("a_fingerprint_of_a_host_with_no_machine", ("host-bare", hashed, print_, None), "no_machine"),
        ("a_hardware_proof_of_the_other_kind", by("secure_enclave", "tpm", "host-tpm"), "other_kind"),
        ("a_fingerprint_of_a_host_with_a_key", ("host-tpm", hashed, print_, None), "other_kind"),
        ("a_key_for_a_host_with_a_fingerprint", by("tpm2", "tpm", "host-print"), "other_kind"),
        ("another_key", by("tpm2", "enclave", "host-tpm"), "bad_signature"),
        ("a_proof_for_another_host", ("host-tpm", hashed, by("tpm2", "tpm", "host-enclave")[2], None), "bad_signature"),
        ("a_proof_for_another_request", ("host-tpm", hashed, by("tpm2", "tpm", "host-tpm", another)[2], None), "bad_signature"),
        ("a_high_s", ("host-tpm", hashed, high, None), "bad_signature"),
        ("another_fingerprint", ("host-print", hashed, {**print_, "value": sha256(b"another machine").hex()}, None), "other_fingerprint"),
    ]
    out = []
    for name, (host_id, request_hash, proof, raw), code in cases:
        read_machine(proof)
        try:
            check_proof(world, host_id, request_hash, proof)
            got = None
        except Refused as refused:
            got = refused.code
        assert got == code, (name, got)
        case = {"name": name, "host_id": host_id, "request_hash": request_hash.hex(), "proof": proof}
        if raw is not None:
            case["input"] = proof_input(world.account, host_id, request_hash).hex()
            case["key_signature"] = raw.hex()
        out.append({**case, "expect": {"accepted": True} if got is None else {"refused": got}})
    return out


def auto_cases(world):
    now = world.now
    copies = {
        "an_hour_old": world.copy("an_hour_old", now - 3_600_000),
        "exactly_w_old": world.copy("exactly_w_old", now - custody.W_MS),
        "older_than_w": world.copy("older_than_w", now - custody.W_MS - 1),
    }
    statement, signature = world.request()

    def proved(by="auto", statement=statement, kind="tpm2", key="tpm"):
        ask = {"by": by, "machine": world.proof(kind, key, "host-tpm", sha256(statement))[0]}
        return {**ask, "session_id": SES_A} if by == "session" else ask

    good = {"own_channel": True, "lock": world.lock(), "highest_seen": "4", "same_network": True, "only_link": True}
    fingerprint = {"by": "auto", "machine": {"kind": "fingerprint", "value": PRINT}}
    unproved = {"by": "auto"}
    broken = {**good["lock"], "signature": world.lock(counter=5)["signature"]}
    late = world.request(time=now // 1000 - 301)
    other_kid = world.request(kid="0a1b2c3d")
    nothing = {"own_channel": False, "lock": None, "highest_seen": "4", "same_network": False, "only_link": False}
    # name, what it changes (`ask`, `held`, `request`, `custodian`,
    # evidence), what it was built for: None, a condition or a refusal.
    cases = [
        ("every_condition_holds", {}, None),
        ("a_host_with_no_statement_and_none_seen", {"lock": None, "highest_seen": "0"}, None),
        ("a_statement_above_the_highest_seen", {"highest_seen": "3"}, None),
        ("a_copy_exactly_w_old", {"held": "exactly_w_old"}, None),
        ("asked_by_a_person", {"ask": proved("person")}, 1),
        ("asked_by_a_session", {"ask": proved("session")}, 1),
        ("not_over_the_custodians_own_channel", {"own_channel": False}, 1),
        ("no_statement_though_one_was_seen", {"lock": None}, 2),
        ("a_statement_below_the_highest_seen", {"highest_seen": "5"}, 2),
        ("a_statement_with_another_signature", {"lock": broken}, 2),
        ("a_statement_of_a_removed_manager", {"lock": world.lock(signer="mgr-old")}, 2),
        ("another_hosts_statement", {"lock": world.lock(host_id="host-enclave")}, 2),
        ("a_host_locked_by_hand", {"lock": world.lock(locked=True)}, 2),
        ("automatic_unlock_switched_off", {"lock": world.lock(auto=False)}, 2),
        ("another_network", {"same_network": False}, 3),
        ("another_link", {"only_link": False}, 3),
        ("no_machine_proof", {"ask": unproved}, 4),
        ("a_proof_of_another_kind", {"ask": fingerprint}, 4),
        ("a_proof_by_another_key", {"ask": proved(key="enclave")}, 4),
        ("a_copy_older_than_w", {"held": "older_than_w"}, 5),
        # Two conditions fail: the first is named, pair by pair.
        ("a_person_and_another_channel", {"ask": proved("person"), "own_channel": False}, 1),
        ("another_channel_and_a_lock", {"own_channel": False, "lock": world.lock(locked=True)}, 1),
        ("a_removed_managers_statement_of_another_host", {"lock": world.lock(signer="mgr-old", host_id="host-enclave")}, 2),
        ("another_hosts_lock", {"lock": world.lock(host_id="host-enclave", locked=True)}, 2),
        ("a_lock_and_the_off_switch", {"lock": world.lock(locked=True, auto=False)}, 2),
        ("the_off_switch_and_another_network", {"lock": world.lock(auto=False), "same_network": False}, 2),
        ("another_network_and_another_link", {"same_network": False, "only_link": False}, 3),
        ("another_link_and_no_proof", {"only_link": False, "ask": unproved}, 3),
        ("no_proof_and_an_old_copy", {"ask": unproved, "held": "older_than_w"}, 4),
        ("every_condition_fails", {**nothing, "ask": {"by": "person"}, "held": "older_than_w"}, 1),
        # A refusal of the request's own checks comes before every condition.
        ("no_custodian_of_the_host", {**nothing, "custodian": "viewer-1"}, "not_a_custodian"),
        ("a_request_signed_by_another_key", {**nothing, "request": (statement, custody.ed_sign(b"\x92" * 32, statement))}, "bad_request"),
        ("no_copy_held", {**nothing, "held": None}, "no_custody"),
        ("a_request_for_another_storage_key", {**nothing, "request": other_kid}, "storage_kid_not_current"),
        ("a_request_301_s_old", {**nothing, "request": late}, "time"),
    ]
    out = []
    for name, changes, built_for in cases:
        asked, signed = changes.get("request", (statement, signature))
        ask = changes.get("ask", proved(statement=asked))
        held = changes.get("held", "an_hour_old")
        custodian = changes.get("custodian", "mgr-1")
        evidence = {key: changes.get(key, value) for key, value in good.items()}
        pending = pending_message(asked, signed, ask)
        read_pending(pending)
        try:
            failed = check_auto(world, custodian, pending, copies[held] if held else None, now, evidence)
        except custody.Refused as refused:
            assert refused.code == built_for, (name, refused.code)
            expect = {"refused": refused.code}
        else:
            assert (failed and failed[0]) == built_for, (name, failed)
            expect = {"condition": failed[0], "reason": failed[1]} if failed else {"released": True}
        lock = evidence["lock"]
        out.append(
            {
                "name": name,
                "custodian": custodian,
                "held": held,
                "now": now,
                "pending": text_of(pending),
                "evidence": {**evidence, "lock": lock and {key: value.hex() for key, value in lock.items()}},
                "expect": expect,
            }
        )
    reasons = [c["expect"]["reason"] for c in out if "reason" in c["expect"]]
    assert {c["expect"].get("condition") for c in out} == {None, 1, 2, 3, 4, 5} and len(set(reasons)) >= 15
    return {
        "storage_key": STORAGE_KEY.hex(),
        "copies": {name: jcs(copy) for name, copy in copies.items()},
        "cases": out,
    }


def state_cases(now):
    default = {"service": "Agora", "ref": "Agora:Playground"}
    of_group, of_session = {**default, "group_id": GROUP}, {**default, "session_id": SES_A}
    fish = {"service": "Fish Audio", "ref": "FISH_AUDIO_DEMO_KEY"}
    started = {"state": "locked", "since": now, "cause": "start", "lock": 0, "defaults": []}
    by_hand = {**started, "cause": "manager", "by": "mgr-1", "lock": 3, "defaults": [of_group]}
    unlocked = {**started, "state": "unlocked", "cause": "grant", "by": "mgr-1"}
    session = {**unlocked, "state": "session", "sessions": [SES_A]}
    cases = [
        ("a_host_that_started", started, None),
        ("a_host_a_manager_locked", by_hand, None),
        ("a_host_locked_by_a_command", {**started, "cause": "command"}, None),
        ("a_host_whose_session_ended", {**started, "cause": "session_end", "lock": 3}, None),
        ("a_removed_host", {**started, "cause": "removed"}, None),
        ("an_unlocked_host", unlocked, None),
        ("an_unlocked_host_that_names_nobody", but(unlocked, "by"), None),
        ("a_host_open_for_two_sessions", {**session, "sessions": [SES_A, SES_B]}, None),
        ("the_highest_counter_json_carries", {**started, "lock": MAX_SAFE}, None),
        ("a_default_of_each_scope", {**started, "defaults": [default, of_group, of_session, fish]}, None),
        ("defaults_sorted_by_service_ignoring_case", {**started, "defaults": [{**default, "service": "agora"}, fish]}, None),
        ("a_host_that_found_no_agent_tools", {**started, "tools": {"version": 0, "missing": []}}, None),
        ("a_host_that_misses_two_tools", {**by_hand, "tools": {"version": 7, "missing": ["dialf", "my-gh"]}}, None),
        ("not_an_object", "locked", "cred"),
        ("another_member", {**started, "host_id": "dev-1"}, "cred"),
        ("another_state", {**started, "state": "open"}, "state"),
        ("a_session_state_with_no_sessions", but(session, "sessions"), "sessions"),
        ("a_session_state_for_none", {**session, "sessions": []}, "sessions"),
        ("sessions_out_of_order", {**session, "sessions": [SES_B, SES_A]}, "sessions"),
        ("a_session_twice", {**session, "sessions": [SES_A, SES_A]}, "sessions"),
        ("another_session_id", {**session, "sessions": ["ses-1"]}, "sessions"),
        ("a_locked_host_with_sessions", {**started, "sessions": [SES_A]}, "sessions"),
        ("no_since", but(started, "since"), "since"),
        ("another_cause", {**started, "cause": "restart"}, "cause"),
        ("a_locked_host_by_a_grant", {**started, "cause": "grant"}, "cause"),
        ("an_unlocked_host_with_no_grant", {**unlocked, "cause": "manager"}, "cause"),
        ("a_start_by_a_manager", {**started, "by": "mgr-1"}, "by"),
        ("a_null_by", {**by_hand, "by": None}, "by"),
        ("a_by_that_is_no_device_id", {**by_hand, "by": "my phone"}, "by"),
        ("no_lock", but(started, "lock"), "lock"),
        ("a_negative_lock", {**started, "lock": -1}, "lock"),
        ("no_defaults", but(started, "defaults"), "defaults"),
        ("a_default_for_a_group_and_a_session", {**started, "defaults": [{**of_group, "session_id": SES_A}]}, "defaults"),
        ("a_default_with_no_ref", {**started, "defaults": [but(default, "ref")]}, "defaults"),
        ("a_default_with_another_member", {**started, "defaults": [{**default, "repo": "github.com/agora-build/atem"}]}, "defaults"),
        ("a_default_that_is_the_list_of_names", {**started, "defaults": [{**default, "ref": "atem.names"}]}, "defaults"),
        ("a_default_that_is_the_agent_tools", {**started, "defaults": [{**default, "ref": "Atem.Tools"}]}, "defaults"),
        ("a_default_outside_the_service_rule", {**started, "defaults": [{**default, "service": "Agora:"}]}, "defaults"),
        ("two_defaults_of_the_host_for_a_service", {**started, "defaults": [default, {**default, "ref": "Agora:Live"}]}, "defaults"),
        ("two_defaults_for_a_service_in_another_case", {**started, "defaults": [default, {"service": "agora", "ref": "agora:Live"}]}, "defaults"),
        ("a_default_whose_ref_is_of_another_service", {**started, "defaults": [{**default, "ref": "Cloudflare:Production"}]}, "defaults"),
        ("defaults_out_of_order_by_service", {**started, "defaults": [fish, default]}, "defaults"),
        ("defaults_out_of_order_by_id", {**started, "defaults": [of_session, of_group]}, "defaults"),
        ("null_tools", {**started, "tools": None}, "tools"),
        ("tools_with_no_version", {**started, "tools": {"missing": []}}, "tools"),
        ("tools_with_another_member", {**started, "tools": {"version": 0, "missing": [], "on": []}}, "tools"),
        ("a_tools_version_below_0", {**started, "tools": {"version": -1, "missing": []}}, "tools"),
        ("a_missing_tool_twice", {**started, "tools": {"version": 1, "missing": ["dialf", "dialf"]}}, "tools"),
        ("a_missing_tool_that_is_no_id", {**started, "tools": {"version": 1, "missing": ["my gh"]}}, "tools"),
    ]
    return [judged(name, value, read_state, why_not) for name, value, why_not in cases]


ABOUT = (
    "Credential requests, an unlock's ask with its machine proof, automatic unlock and a host's lock state "
    "(designs/credentials.md \"Requests\", \"Lock states\", \"Unlock\"), over credentials/device-list-v1.json with "
    "`entries` after it. `json` and `pending` are the exact text a reader is given; an accepted one is canonical. "
    "Hex but for what a wire form carries; `highest_seen` a decimal string."
)


def build(directory):
    world = World(directory)
    full, terminal, requests = request_cases(world.now)
    messages = message_cases(world, full, terminal)
    asks = ask_cases(world)
    proofs = proof_cases(world)
    states = state_cases(world.now)
    out = {
        "schema": "atem-cred-request-vectors-v1",
        "about": ABOUT,
        "inputs": {
            "account": world.account,
            "device_list": "credentials/device-list-v1.json",
            "entries": world.added,
            "head": world.state.head(),
            "machine_keys": {name: {"secret": secret.hex(), "pub": world.key(name)["pub"]} for name, secret in SECRETS.items()},
        },
        "requests": requests,
        "messages": messages,
        "asks": asks,
        "machine_proofs": proofs,
        "auto": auto_cases(world),
        "states": states,
    }
    for cases in (requests, messages, asks, proofs, out["auto"]["cases"], states):
        assert len({c["name"] for c in cases}) == len(cases)
    # Every reason a reader has is some case's.
    for cases, reasons in (
        (requests, 8),
        (messages, 5 + 7),
        (asks, 4),
        (proofs, 5),
        (states, 9),
    ):
        assert len({c["expect"].get("refused") for c in cases} - {None}) == reasons, reasons
    return out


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
