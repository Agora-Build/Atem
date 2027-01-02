// The shared r9 vectors (designs/protocol/fixtures/r9-vectors-*.json), the
// host-work prompt-framing vectors (fixtures/host-work/prompt-framing-v1.json,
// framing-size-v1.json), the host-work request, result_id, answers, reply
// result and workspace result vectors
// (fixtures/host-work/requests-v1.json), the item vectors
// (fixtures/host-work/items-v1.json), the schedule vectors
// (fixtures/host-work/schedules-v1.json), the session descriptor vectors
// (fixtures/session/descriptors-v1.json), the files-in-chat vectors
// (fixtures/session/files-v1.json), questions and plans
// (fixtures/session/approvals-v1.json), the machine's numbers
// (fixtures/session/load-v1.json), the owner's commands
// (fixtures/session/commands-v1.json), the identity vectors
// (fixtures/session/identity-v1.json), the account Credentials vectors
// (fixtures/credentials/credentials-v1.json), the host lock vectors
// (fixtures/credentials/host-lock-v1.json), the credential request vectors
// (fixtures/credentials/cred-requests-v1.json), the unlock custody vectors
// (fixtures/custody/custody-v1.json), the K rotation v2 vectors
// (fixtures/keys/keys-v1.json), the group repos document vectors
// (fixtures/groups/group-repos-v1.json) and the memory, skill and vault
// row vectors (fixtures/rows/rows-v1.json) run through the WASM binding under
// Node. Usage:
//   node conformance.mjs <wasm-bindgen nodejs pkg dir> <fixtures dir>
// The same checks run through Kotlin (bindings/kotlin/Conformance.kt) and
// Swift (bindings/swift/Tests/…/ConformanceTests.swift).
import { createRequire } from "node:module";
import { readFileSync, readdirSync } from "node:fs";
import { createHash, createHmac, createPrivateKey, sign as nodeSign } from "node:crypto";
import { join, resolve } from "node:path";

const [pkgDir, fixturesDir] = process.argv.slice(2).map((p) => resolve(p));
const require = createRequire(import.meta.url);
const m = require(join(pkgDir, "atem_client_ffi.js"));

const load = (name) => JSON.parse(readFileSync(join(fixturesDir, `${name}.json`), "utf8"));
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const b64u = (s) => new Uint8Array(Buffer.from(s, "base64url"));
const utf8 = (s) => new Uint8Array(Buffer.from(s, "utf8"));
const str = (v) => JSON.stringify(v);
const head = (h) => ({ seq: h.seq, hash: h.hash });

let passed = 0;
const failures = [];
function check(name, f) {
  try {
    f();
    passed++;
  } catch (e) {
    failures.push(`${name}: ${e && e.stack ? e.stack.split("\n").slice(0, 3).join(" | ") : e}`);
  }
}
function eq(a, b, what = "") {
  const sa = typeof a === "string" ? a : str(a);
  const sb = typeof b === "string" ? b : str(b);
  if (sa !== sb) throw new Error(`${what} expected ${sb} got ${sa}`);
}
// Equal whatever order their object keys are in.
const sorted = (v) =>
  Array.isArray(v) ? v.map(sorted) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v;
const same = (a, b, what) => eq(str(sorted(a)), str(sorted(b)), what);
function throwsCode(f, code) {
  try {
    f();
  } catch (e) {
    if (e.code === code || e.detail === code) return e;
    throw new Error(`expected ${code}, got ${e.kind}/${e.code}/${e.detail}`);
  }
  throw new Error(`expected ${code}, nothing thrown`);
}

const enc = load("r9-vectors-encoding");
const keys = load("r9-vectors-keys").keys;
const mlog = load("r9-vectors-membership-log");
const rec = load("r9-vectors-recovery");
const hs = load("r9-vectors-channel-handshake");
const grant = load("r9-vectors-browser-grant");
const push = load("r9-vectors-push-hint");

const ACCOUNT = mlog.account_id;
const GENESIS = mlog.genesis_hash;
const byLabel = Object.fromEntries([...mlog.log, ...mlog.others].map((v) => [v.label, v]));
const entry = (label) => str(byLabel[label].entry);
const L = mlog.log.map((v) => str(v.entry));
const NOW = { wallMs: 1793264001000, monoMs: 1000, bootId: "boot-1" };
const logL = () => m.MembershipLog.verify(ACCOUNT, GENESIS, L, NOW);

// ---------------------------------------------------------------- encoding
check("enc fields", () => eq(hex(m.encodeFields(enc.enc[0].fields_utf8.map(utf8))), enc.enc[0].hex));
check("enc u64", () => eq(hex(m.encodeFields([unhex("0000000000000006")])), enc.enc[1].hex));
check("jcs", () => eq(m.canonicalJson(enc.jcs[0].input), enc.jcs[0].jcs));
check("jcs refuses duplicates and floats", () => {
  throwsCode(() => m.canonicalJson('{"a":1,"a":2}'), "not_strict_json");
  throwsCode(() => m.canonicalJson('{"a":1.5}'), "not_strict_json");
});
check("p256 low S only", () => {
  const p = enc.p256_low_s;
  const pub = unhex(keys[p.key].auth.pub_hex);
  m.verifyRawSignature("p256", pub, unhex(p.message_hex), unhex(p.sig_low_s_hex));
  throwsCode(() => m.verifyRawSignature("p256", pub, unhex(p.message_hex), unhex(p.sig_high_s_hex)), "high_s");
});
check("ed25519 strict", () => {
  const e = enc.ed25519_strict;
  const pub = unhex(keys[e.key].host_key.pub_hex);
  m.verifyRawSignature("ed25519", pub, unhex(e.message_hex), unhex(e.sig_hex));
  const bad = unhex(e.sig_hex);
  bad[63] ^= 1;
  throwsCode(() => m.verifyRawSignature("ed25519", pub, unhex(e.message_hex), bad), "bad_signature");
});

// -------------------------------------------------------------------- keys
check("test keys: label derivation and public halves", () => {
  for (const device of ["dev-mac", "dev-phone", "dev-ipad", "dev-newmac"]) {
    for (const part of ["auth", "enc"]) {
      const k = keys[device][part];
      eq(m.hashFields([utf8("atem-r9-test-key"), utf8(`${device} ${part}`)]), k.secret_hex, `${device} ${part} label`);
      const store = new m.SoftwareKeyStore();
      if (part === "auth") store.insertP256("k", unhex(k.secret_hex));
      else store.insertX25519("k", unhex(k.secret_hex));
      eq(hex(store.publicKey("k").raw), k.pub_hex, `${device} ${part} public`);
      m.checkPublicKey(part === "auth" ? "p256" : "x25519", unhex(k.pub_hex));
    }
  }
  const store = new m.SoftwareKeyStore();
  store.insertEd25519("h", unhex(keys["host-a"].host_key.secret_hex));
  eq(hex(store.publicKey("h").raw), keys["host-a"].host_key.pub_hex, "host-a");
  store.insertEd25519("s", unhex(keys["svc-discord"].auth.secret_hex));
  eq(hex(store.publicKey("s").raw), keys["svc-discord"].auth.pub_hex, "svc-discord");
});
check("enc_kid", () => eq(m.encKid(unhex(keys["dev-phone"].enc.pub_hex)), push.open_details[0].enc_kid));

// -------------------------------------------------------------- membership
check("log L verifies to its head", () => eq(logL().head(), { seq: mlog.head.seq, hash: mlog.head.hash }));
check("every entry: jcs, signing input, entry_hash", () => {
  for (const v of [...mlog.log, ...mlog.others]) {
    if (v.label === "K7_current_no_kit_sig") continue;
    // A set out of order, a body over the size cap: the signed-object parse
    // itself refuses it.
    if (v.reason === "array_not_canonical" || v.reason === "too_large") {
      throwsCode(() => m.signedObjectInfo(str(v.entry)), v.reason);
      continue;
    }
    // An entry of an action this verifier doesn't know is read by the log
    // alone (designs/groups.md §8).
    if (v.hold !== undefined) continue;
    const info = m.signedObjectInfo(str(v.entry));
    if (v.jcs !== undefined) eq(info.bodyJcs, v.jcs, `${v.label} jcs`);
    if (v.signing_input_hex !== undefined) eq(hex(info.signingInput), v.signing_input_hex, `${v.label} input`);
    eq(info.entryHash, v.entry_hash, `${v.label} hash`);
  }
});
check("kit current without kit_sig is refused", () =>
  throwsCode(() => m.signedObjectInfo(entry("K7_current_no_kit_sig")), "kit_sig_missing"));
check("members and hosts of L", () => {
  const log = logL();
  const phone = log.member("dev-phone");
  eq(phone.kind, "native");
  eq(phone.status, "active");
  eq(hex(phone.authKey.raw), keys["dev-phone"].auth.pub_hex);
  eq(hex(phone.encKey.raw), keys["dev-phone"].enc.pub_hex);
  eq(log.member("dev-ipad").status, "removed");
  eq(log.member("svc-discord").kind, "service");
  eq(hex(log.host("host-a").hostKey.raw), keys["host-a"].host_key.pub_hex);
  eq(log.host("host-a").hostTrustGen, 1);
});
check("E7 extends L; its hedged retry is the same entry", () => {
  const log = logL();
  const r = log.extend([entry("E7")], NOW);
  eq(r.appended, 1);
  eq(r.stop, null);
  eq(r.head.hash, byLabel.E7.entry_hash);
  eq(m.signedObjectInfo(entry("E7_retry")).entryHash, byLabel.E7.entry_hash);
});
check("refusals in context", () => {
  const stop = (labels, base = L) => {
    const log = m.MembershipLog.verify(ACCOUNT, GENESIS, base, NOW);
    return log.evaluate(labels.map(entry), NOW).stop;
  };
  eq(stop(["E7", "X8_badsig"]), { type: "invalid", index: 1, code: "bad_signature" });
  eq(stop(["C6_mac"]).outcome, "freeze");
  eq(stop(["C6_ipad"]).outcome, "ignored:signer_removed");
  eq(stop(["X7_ipad"]).type, "invalid");
  eq(stop(["KB7", "KB8_stale"]), { type: "invalid", index: 1, code: "blob_version_not_increasing" });
  eq(stop(["R7_wrong_key"]), { type: "invalid", index: 0, code: "bad_signature" });
});
check("a recovery_add waits 24 h on the verifier's clock", () => {
  const log = logL();
  const r = log.extend([entry("R7")], NOW);
  eq(r.appended, 1);
  const pending = log.pendingRecovery(NOW);
  eq(pending.length, 1);
  eq(pending[0].entryHash, byLabel.R7.entry_hash);
  eq(pending[0].subject, "dev-newmac");
  eq(pending[0].effectiveAt, NOW.wallMs + 86400000);
  eq(log.member("dev-newmac").status, "pending");
});
// A host's refusal of a hello and the next step (r9-vectors-held-tail's
// hello_refusals; #234 item 2): a busy naming a recovery is a host paired
// during the account's recovery and waiting for it, host_waits_for_recovery
// with the recovery's entryHash and when it takes effect on the host's
// clock (effectiveAt), apart from this device's own wait_for_recovery; a
// busy carrying unknown_action is a host held at an entry of an action its
// verifier doesn't know (designs/groups.md §8), host_needs_update with
// the entry's seq and action; a record the connection wouldn't read throws
// malformed.
const heldTail = load("r9-vectors-held-tail");
check("hello refusals: the next step, a waiting host's recovery and a host that needs an update among them", () => {
  const refusals = heldTail.hello_refusals;
  eq(refusals.length, 20);
  let waits = 0;
  let updates = 0;
  for (const c of refusals) {
    if (c.next === null) {
      throwsCode(() => m.refusedNextStep(str(c.error)), "malformed");
      continue;
    }
    const want = { type: c.next.type };
    if ("entry_hash" in c.next) want.entryHash = c.next.entry_hash;
    if ("effective_at" in c.next) want.effectiveAt = c.next.effective_at;
    if ("need_before" in c.next) want.needBefore = c.next.need_before;
    if ("seq" in c.next) want.seq = c.next.seq;
    if ("action" in c.next) want.action = c.next.action;
    if (want.type === "host_waits_for_recovery") waits++;
    if (want.type === "host_needs_update") updates++;
    same(m.refusedNextStep(str(c.error)), want, c.case);
  }
  eq([waits, updates], [2, 3]);
});
check("the log's durable snapshot restores against the app's anchors", () => {
  const log = logL();
  log.extend([entry("R7")], NOW);
  const saved = log.storedJson();
  const later = { wallMs: NOW.wallMs + 3600000, monoMs: NOW.monoMs + 3600000, bootId: "boot-1" };
  const restored = m.MembershipLog.fromStored(ACCOUNT, GENESIS, saved, later);
  eq(restored.head(), log.head());
  eq(restored.pendingRecovery(later)[0].effectiveAt, NOW.wallMs + 86400000, "same boot: from first sight");
  const reboot = { wallMs: NOW.wallMs + 7200000, monoMs: 500, bootId: "boot-2" };
  eq(m.MembershipLog.fromStored(ACCOUNT, GENESIS, saved, reboot).pendingRecovery(reboot)[0].effectiveAt, reboot.wallMs + 86400000, "another boot: nothing waited was persisted");
  const e = throwsCode(() => m.MembershipLog.fromStored("acct-other", GENESIS, saved, NOW), "account_mismatch");
  eq(e.kind, "stored");
  throwsCode(() => m.MembershipLog.fromStored(ACCOUNT, byLabel.SUB1.entry_hash, saved, NOW), "genesis_mismatch");
  throwsCode(() => m.MembershipLog.fromStored(ACCOUNT, GENESIS, saved.slice(0, saved.length / 2), NOW), "malformed");
  throwsCode(() => m.MembershipLog.fromStored(ACCOUNT, GENESIS, saved.replace("{", '{"extra":1,'), NOW), "stored_invalid");
});
check("a wait-ended decision survives the snapshot", () => {
  const log = logL();
  log.extend([entry("R7")], NOW);
  const day = { wallMs: NOW.wallMs + 86400000, monoMs: NOW.monoMs + 86400000, bootId: "boot-1" };
  eq(log.advance(day).length > 0, true);
  const saved = log.storedJson();
  eq(saved.includes('"reason":"wait_ended"'), true);
  const restored = m.MembershipLog.fromStored(ACCOUNT, GENESIS, saved, day);
  eq(restored.member("dev-newmac").status, "active");
  eq(restored.extend([entry("N8")], day).appended, 1, "N8 relies on the decision");
  throwsCode(() => m.MembershipLog.fromStored(ACCOUNT, GENESIS, saved.replaceAll('"v":1', '"v":2'), day), "unsupported_version");
});
check("draft + publish reproduces E7 byte for byte (RFC 6979)", () => {
  const log = logL();
  const e7 = byLabel.E7.entry.body;
  const body = log.draftEntry("dev-phone", e7.signed_at, str({ action: "remove", device_id: e7.device_id }));
  eq(body, byLabel.E7.jcs);
  const store = new m.SoftwareKeyStore();
  store.insertP256("dev-phone/auth", unhex(keys["dev-phone"].auth.secret_hex));
  const p = new m.EntryPublisher();
  p.prepare(log, body);
  if (!p.preparedJson()) throw new Error("prepared state not persisted");
  const req = p.sign(store, "dev-phone/auth", undefined);
  eq(req.entryHash, byLabel.E7.entry_hash);
  eq(req.expected, head(mlog.head));
  eq(m.canonicalJson(req.entryJson), m.canonicalJson(entry("E7")));
  // A restart: the saved state resumes (one append per device, so the old
  // object goes first).
  const saved = p.preparedJson();
  p.free();
  const resumed = m.EntryPublisher.resume(saved);
  eq(resumed.outstanding().entryHash, byLabel.E7.entry_hash);
  eq(resumed.replyStored(log, NOW), { type: "committed", head: { seq: 7, hash: byLabel.E7.entry_hash } });
  eq(log.head().seq, 7);
  eq(resumed.preparedJson(), undefined);
});
check("a draft the verifier would refuse is refused before signing", () => {
  throwsCode(() => logL().draftEntry("dev-phone", 1, str({ action: "remove" })), "membership_invalid");
});

check("capacity and the service change guard (D23)", () => {
  const log = logL();
  eq(log.capacity(), { entries: 6, maxEntries: 1024, members: 3, maxMembers: 256, hosts: 1, maxHosts: 64, level: "ok", entriesLevel: "ok", membersLevel: "ok", hostsLevel: "ok" });
  const e5 = byLabel.E5.entry.body;
  const svc = e5.member;
  const at = e5.signed_at;
  const day = 86400000;
  const change = (ops, expiresAt) => str({ action: "set_roles", device_id: "svc-discord", roles: ["service"], scope: { ...svc.scope, ops }, expires_at: expiresAt });
  const renew = change(svc.scope.ops, svc.expires_at + day);
  eq(log.checkChange(renew, at + 3600000), { type: "service_change_too_soon", lastSignedAt: at, retryAt: at + day }, "a renewal within 24 h");
  eq(log.checkChange(renew, at + day), null, "after 24 h");
  eq(log.checkChange(change(["view"], svc.expires_at), at + 3600000), null, "narrowing");
  eq(log.checkChange(str({ action: "remove", device_id: "svc-discord" }), at + 3600000), null, "removal");
  const hostKey = byLabel.E2.entry.body.host.host_key;
  eq(log.checkChange(str({ action: "add_host", host: { host_id: "host-b", host_trust_gen: 1, host_key: hostKey } }), at), null, "a host with room");
  throwsCode(() => log.checkChange(str({ action: "remove" }), at), "membership_invalid");
});

check("check_change keeps a k_backup's listed kids; check_k_backup_prune prunes only the tail (#234)", () => {
  const log = logL();
  eq(log.extend([entry("KB7"), entry("KB8")], NOW).appended, 2);
  const kb8 = byLabel.KB8.entry.body.k_backup;
  eq(kb8.kids, ["7a3c9e10", "b982533d", "1f2e3d4c"]);
  const backup = (kids) => str({ action: "k_backup", k_backup: { ...kb8, blob_version: 5, kids } });
  const at = byLabel.KB8.entry.body.signed_at + 1;
  eq(log.checkChange(backup(kb8.kids), at), null, "the same kids again");
  eq(log.checkChange(backup(["c0ffee00", ...kb8.kids]), at), null, "a new current kid");
  eq(log.checkChange(backup(["b982533d", "1f2e3d4c"]), at), { type: "k_backup_drops_kid", kid: "7a3c9e10" }, "the rollback");
  eq(log.checkChange(backup(["7a3c9e10", "b982533d"]), at), { type: "k_backup_drops_kid", kid: "1f2e3d4c" }, "a prune not declared");
  eq(log.checkChange(backup(["b982533d", "7a3c9e10", "1f2e3d4c"]), at), { type: "k_backup_older_kid_first", kid: "b982533d" }, "an older kid first");
  eq(log.checkChange(backup(["7a3c9e10", "1f2e3d4c", "b982533d"]), at), { type: "k_backup_out_of_order", kid: "1f2e3d4c" }, "kept kids reordered");
  eq(log.checkChange(backup([...kb8.kids, "c0ffee00"]), at), { type: "k_backup_out_of_order", kid: "c0ffee00" }, "a new kid not first");
  eq(log.checkKBackupPrune(backup(["7a3c9e10", "b982533d"]), at, ["1f2e3d4c"]), null, "the oldest pruned");
  eq(log.checkKBackupPrune(backup(["7a3c9e10"]), at, ["b982533d", "1f2e3d4c"]), null, "every older kid pruned");
  eq(log.checkKBackupPrune(backup(["7a3c9e10", "1f2e3d4c"]), at, ["b982533d"]), { type: "k_backup_prune_not_trailing", kid: "b982533d" }, "not trailing");
  eq(log.checkKBackupPrune(backup(["b982533d", "1f2e3d4c"]), at, ["7a3c9e10"]), { type: "k_backup_prune_not_trailing", kid: "7a3c9e10" }, "never the current kid");
  const remove = str({ action: "remove", device_id: "svc-discord" });
  eq(log.checkKBackupPrune(remove, at, []), null, "another action");
  eq(log.checkKBackupPrune(remove, at, ["1f2e3d4c"]), { type: "k_backup_prune_not_trailing", kid: "1f2e3d4c" }, "another action prunes nothing");
  eq(logL().checkChange(backup(["b982533d"]), at), null, "the account's first backup");
});

check("service builders: add, set_roles, renewal, narrowing (§R9.6)", () => {
  const log = logL();
  const e5 = byLabel.E5.entry.body;
  const svc = e5.member;
  const at = e5.signed_at;
  const day = 86400000;
  const svcKey = unhex(keys["svc-discord"].auth.pub_hex);
  // E5's member, rebuilt from its parts in another order: the vector's bytes.
  const shuffled = { hosts: svc.scope.hosts, ops: [...svc.scope.ops].reverse().filter((op) => op !== "view") };
  eq(m.serviceAddAction("svc-discord", "ed25519", svcKey, shuffled, svc.expires_at, at), m.canonicalJson(str({ action: "add", member: svc })));
  eq(log.serviceGrant("svc-discord"), { scope: { hosts: svc.scope.hosts, groups: null, sessions: null, ops: svc.scope.ops }, expiresAt: svc.expires_at });
  eq(log.serviceGrant("dev-phone") ?? null, null);
  const newSvc = m.serviceAddAction("svc-new", "ed25519", svcKey, { hosts: ["host-a"], ops: ["prompt"], sessions: ["ses-bbbbbbbbbbbb", "ses-aaaaaaaaaaaa"] }, at + 3600000, at);
  eq(JSON.parse(newSvc).member.scope, { hosts: ["host-a"], ops: ["prompt", "view"], sessions: ["ses-aaaaaaaaaaaa", "ses-bbbbbbbbbbbb"] });
  log.draftEntry("dev-phone", at, newSvc);
  eq(log.checkChange(newSvc, at), null, "an add with room");
  const change = (ops, expiresAt) => m.canonicalJson(str({ action: "set_roles", device_id: "svc-discord", roles: ["service"], scope: { ...svc.scope, ops }, expires_at: expiresAt }));
  const renew = log.serviceRenewalAction("svc-discord", svc.expires_at + day, at + day);
  eq(renew, change(svc.scope.ops, svc.expires_at + day), "renewal");
  eq(log.checkChange(renew, at + 3600000), { type: "service_change_too_soon", lastSignedAt: at, retryAt: at + day }, "a renewal is paced");
  const narrow = log.serviceNarrowingAction("svc-discord", { ...svc.scope, ops: ["view"] }, null, at + 3600000);
  eq(narrow, change(["view"], svc.expires_at), "narrowing");
  eq(log.checkChange(narrow, at + 3600000), null, "a narrowing isn't paced");
  eq(m.serviceSetRolesAction("svc-discord", { ...svc.scope, ops: ["view"] }, svc.expires_at, at), narrow);
  throwsCode(() => log.serviceNarrowingAction("svc-discord", { ...svc.scope, ops: ["stop", "view"] }, null, at), "not_a_narrowing");
  throwsCode(() => log.serviceNarrowingAction("svc-discord", svc.scope, null, at), "not_a_narrowing");
  throwsCode(() => log.serviceRenewalAction("svc-discord", svc.expires_at, at), "not_a_renewal");
  throwsCode(() => log.serviceRenewalAction("dev-phone", svc.expires_at + day, at), "not_a_service");
  throwsCode(() => m.serviceSetRolesAction("svc-discord", { hosts: [], ops: ["view"] }, svc.expires_at, at), "bad_scope");
  throwsCode(() => m.serviceSetRolesAction("svc-discord", { hosts: ["host-a"], ops: ["fly"] }, svc.expires_at, at), "bad_scope");
  throwsCode(() => m.serviceSetRolesAction("svc-discord", { hosts: ["host-a"], ops: [] }, at + 90 * day + 1, at), "service_expiry");
  throwsCode(() => m.serviceAddAction("svc-x", "x25519", unhex(keys["dev-phone"].enc.pub_hex), { hosts: ["host-a"], ops: [] }, at, at), "wrong_alg");
});
// r9_svc vectors: atem-client's own file (crates/atem-client/vectors),
// next to the shared fixtures' repository.
const svcFp = JSON.parse(readFileSync(join(fixturesDir, "../../../crates/atem-client/vectors/r9-svc-fingerprint.json"), "utf8"));
check("service key fingerprint r9_svc (atem-client vectors)", () => {
  for (const c of svcFp.valid) {
    eq(hex(b64u(c.auth_key.pub)), c.pub_hex, c.case);
    eq(m.serviceKeyFingerprint(c.auth_key.alg, b64u(c.auth_key.pub)), c.fingerprint, c.case);
  }
  for (const c of svcFp.invalid) throwsCode(() => m.serviceKeyFingerprint(c.auth_key.alg, b64u(c.auth_key.pub)), c.code);
  const discord = svcFp.valid.find((c) => c.case.includes("svc-discord"));
  eq(logL().serviceKeyFingerprint("svc-discord"), discord.fingerprint);
  eq(logL().serviceKeyFingerprint("dev-phone") ?? null, null);
});
// The host's own vector (src/memory/account_keys.rs H1_VECTOR): h1. of
// "github.com/agora/atem" under K = [7; 32], kid 0123abcd.
const H1_VECTOR = "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6";
check("repo keys and their keyed hashes", () => {
  eq(m.repoKeyOfRemote("git@github.com:Agora-Build/Atem.git"), "github.com/agora-build/atem");
  eq(m.repoKeyOfRemote("https://user:tok@github.com/Agora-Build/Atem.git/"), "github.com/agora-build/atem");
  eq(m.repoKeyOfRemote("file:///srv/repo.git") ?? null, null);
  eq(m.localFolderKey("Scratch"), "local:Scratch");
  eq(hex(m.repoKeyHashInput("github.com/agora/atem")), hex(utf8("github.com/agora/atem")));
  eq(m.repoKeyHash({ kid: "0123abcd", k: new Uint8Array(32).fill(7) }, "github.com/agora/atem"), H1_VECTOR);
  const mac = createHmac("sha256", Buffer.alloc(32, 7)).update(m.repoKeyHashInput("github.com/agora/atem")).digest();
  eq(m.repoKeyHashFromMac("0123abcd", new Uint8Array(mac)), H1_VECTOR);
  throwsCode(() => m.repoKeyHashFromMac("01.23", new Uint8Array(mac)), "malformed");
  throwsCode(() => m.repoKeyHashFromMac("0123abcd", new Uint8Array(31)), "malformed");
  eq(m.isRepoKeyHash(H1_VECTOR), true);
  eq(m.isRepoKeyHash("h1.0123abcd.zz"), false);
});

// ------------------------- the device list: groups, a host's encryption key
// The vectors of `others` that follow a `chain` on log L (P*, F*, H*, SV*,
// U*, EK*; designs/groups.md): a valid one may carry `expect`, the state
// a verifier derives after it (read here through the log's queries: the
// live groups, the removed ones, the hosts that may message each other, a
// host's machine proof and its encryption keys); a held one `hold`, the
// entry of an action this verifier doesn't know that the list is held at
// (`evaluate` and `extend` stop there, `unknownAction` says where); a
// refused one `valid: false` and `reason` (`evaluate` stops with it at
// index 0; a body the signed-object parse refuses, `array_not_canonical`
// or `too_large`, never reaches the log: `evaluate` throws). `group_set`,
// `group_remove` and `host_enc_key` are also rebuilt by their builders,
// byte for byte, where a builder can write the body.
const BUILT = ["group_set", "group_remove", "host_enc_key"];
// The groups the P* vectors use.
const GROUPS = ["3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3", "8b1d4c7e-2a6f-4e39-b05d-71c8e3f9a4d2", "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15"];
const chained = mlog.others.filter((v) => v.chain !== undefined);
const logAfter = (chain) => {
  const log = logL();
  // A carriage holds at most 64 entries.
  for (let i = 0; i < chain.length; i += 32) eq(log.extend(chain.slice(i, i + 32).map(entry), NOW).stop, null, `chain ${chain}`);
  return log;
};
const hostKeyName = (hostId, gen) => (gen === 1 ? hostId : `${hostId}-gen-${gen}`);
const encKeyOf = (k) => ({ alg: k.alg, raw: b64u(k.pub) });
const pubOut = (raw) => Buffer.from(raw).toString("base64url");
const idsOf = (groups) => groups.map((p) => p.id);
// A group as the vectors' `expect` states it.
const groupOut = (p) => {
  const out = { name: p.name, address: p.address, hosts: p.hosts, messaging: p.messaging };
  if (p.reposHash !== null) out.repos_hash = p.reposHash;
  return out;
};
// What the vectors' `expect` writes down, read through the queries.
const stateOf = (log) => {
  const state = { hosts: {}, groups: {}, removed_groups: [], messaging: [], host_enc_keys: {} };
  const machines = {};
  const keyOut = (k) => ({ enc_kid: k.encKid, pub: pubOut(k.key.raw), seq: k.seq, host_trust_gen: k.hostTrustGen });
  for (const id of ["host-a", "host-b"]) {
    const host = log.host(id);
    const epoch = log.hostMembershipEpoch(id) ?? null;
    if (host) {
      state.hosts[id] = host.hostTrustGen;
      if (epoch === null) throw new Error(`${id}: a host without a membership epoch`);
      if (host.machine) {
        machines[id] = { kind: host.machine.kind };
        if (host.machine.key) machines[id].key = { alg: host.machine.key.alg, pub: pubOut(host.machine.key.raw) };
        if (host.machine.value !== null) machines[id].value = host.machine.value;
      }
    } else eq(epoch, null, `${id} epoch without an add_host`);
    const keysOf = log.hostEncKey(id);
    if (keysOf) {
      state.host_enc_keys[id] = { current: keyOut(keysOf.current) };
      if (keysOf.previous) state.host_enc_keys[id].previous = { ...keyOut(keysOf.previous.key), retired: keysOf.previous.retired, replaced_at_seq: keysOf.previous.replacedAtSeq };
    }
  }
  for (const p of log.groups()) state.groups[p.id] = groupOut(p);
  state.removed_groups = GROUPS.filter((id) => log.groupRemoved(id));
  const granted = idsOf(log.messagingGroups("host-a", "host-b"));
  if (granted.length > 0) state.messaging = [{ hosts: ["host-a", "host-b"], groups: granted }];
  if (Object.keys(machines).length > 0) state.machines = machines;
  return state;
};
check("device list: the queries read every vector's expect, refusals carry their reason, a held list says where it is held", () => {
  let valid = 0;
  let stated = 0;
  let refused = 0;
  let thrown = 0;
  let held = 0;
  for (const v of chained) {
    const log = logAfter(v.chain);
    const before = log.head();
    if (v.hold !== undefined) {
      held++;
      const stop = { type: "unknown_action", index: 0, seq: v.hold.seq, action: v.hold.action };
      // A look changes nothing; an extend remembers where it stopped.
      const looked = log.evaluate([entry(v.label)], NOW);
      same(looked.stop, stop, v.label);
      eq(looked.appended, 0, v.label);
      eq(log.unknownAction(), null, v.label);
      const r = log.extend([entry(v.label)], NOW);
      same(r.stop, stop, v.label);
      eq(r.appended, 0, v.label);
      eq(log.head(), before, `${v.label}: nothing committed`);
      eq(log.frozen(), null, `${v.label}: nothing frozen`);
      same(log.unknownAction(), v.hold, v.label);
      same(log.snapshot().unknownAction(), v.hold, v.label);
      // The whole chain read at once: the entries before it, and the hold.
      const read = m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, ...v.chain.map(entry), entry(v.label)], NOW);
      eq(read.head(), before, v.label);
      same(read.unknownAction(), v.hold, v.label);
      continue;
    }
    if (v.valid === false) {
      refused++;
      let r = null;
      try {
        r = log.evaluate([entry(v.label)], NOW);
      } catch (e) {
        // The parse refuses it before the log sees it: `evaluate` throws
        // that code, nothing is carried.
        if (e.code !== v.reason || !["array_not_canonical", "too_large"].includes(v.reason)) throw new Error(`${v.label}: ${e.kind}/${e.code}/${e.detail}`);
        thrown++;
      }
      if (r !== null) {
        eq(r.stop, { type: "invalid", index: 0, code: v.reason }, v.label);
        eq(r.appended, 0, v.label);
      }
      eq(log.unknownAction(), null, `${v.label}: no hold`);
      continue;
    }
    valid++;
    const r = log.extend([entry(v.label)], NOW);
    eq(r.stop, null, v.label);
    eq(r.appended, 1, v.label);
    eq(r.head.hash, v.entry_hash, v.label);
    eq(log.unknownAction(), null, v.label);
    if (v.expect === undefined) continue;
    stated++;
    same(stateOf(log), v.expect, v.label);
    const granted = v.expect.messaging.length > 0 ? v.expect.messaging[0].groups : [];
    for (const [a, b] of [["host-a", "host-b"], ["host-b", "host-a"]]) {
      eq(idsOf(log.messagingGroups(a, b)), granted, `${v.label} ${a} ${b}`);
      eq(log.mayMessage(a, b), granted.length > 0, `${v.label} ${a} ${b}`);
    }
    // A host and itself are not two hosts.
    eq(log.mayMessage("host-a", "host-a"), false, v.label);
    eq(log.messagingGroups("host-a", "host-a"), [], v.label);
    for (const id of ["host-a", "host-b"]) eq(idsOf(log.hostGroups(id)), Object.entries(v.expect.groups).filter(([, p]) => p.hosts.includes(id)).map(([pid]) => pid).sort(), `${v.label} ${id}`);
    for (const p of log.groups()) {
      same(log.group(p.id), p, v.label);
      same(log.groupByAddress(p.address.toUpperCase()), p, `${v.label}: an address is compared ignoring ASCII case`);
      eq(log.groupRemoved(p.id), false, v.label);
    }
    for (const id of v.expect.removed_groups) eq(log.group(id), null, v.label);
  }
  eq(held, 3);
  // The sets out of order of the actions this verifier knows, and the body
  // over the size cap.
  eq(thrown, 5);
  if (valid < 100 || stated < 29 || refused < 87) throw new Error(`${valid} valid (${stated} with expect), ${refused} refused`);
});
check("device list: a carriage commits up to an unknown action and stops there; the hold ends when the head moves; one that doesn't hold is refused", () => {
  const log = logL();
  const r = log.extend(["P7_add_host_b", "P8_set", "U9_hold"].map(entry), NOW);
  eq(r.appended, 2);
  same(r.stop, { type: "unknown_action", index: 2, seq: 9, action: "group_archive" });
  eq(log.head().seq, 8);
  same(log.unknownAction(), { seq: 9, action: "group_archive" });
  // The entries before it count: the group is live.
  eq(log.groups().length, 1);
  // Nothing behind the held entry is read.
  const again = log.extend(["U9_hold", "P9_second"].map(entry), NOW);
  eq(again.appended, 0);
  eq(log.head().seq, 8);
  // Another entry at that seq this verifier knows moves the head: the hold
  // it remembered names no next entry any more.
  const moved = log.extend([entry("P9_second")], NOW);
  eq(moved.appended, 1);
  eq(moved.stop, null);
  eq(log.unknownAction(), null);
  // An unknown action that doesn't hold (not one past the head) refuses the
  // chain it is read in, and a carriage whole.
  const e = throwsCode(() => m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, entry("U7_wrong_seq")], NOW), "malformed");
  eq(e.kind, "membership");
  eq(e.index, 6);
  const fresh = logL();
  const refused = fresh.extend(["P7_add_host_b", "U7_wrong_seq"].map(entry), NOW);
  eq(refused.appended, 0);
  eq(refused.stop, { type: "invalid", index: 1, code: "malformed" });
  eq(fresh.head().seq, 6);
  eq(fresh.unknownAction(), null);
});
// The group a `group_set` body carries, when every field has the type
// the builder takes (`null` for a body no caller of the builder can
// express: a field missing or of another type).
const groupOf = (group) => {
  if (group === null || typeof group !== "object" || Array.isArray(group)) return null;
  const { id, name, address, hosts, messaging, repos_hash: reposHash } = group;
  if (typeof id !== "string" || typeof name !== "string" || typeof address !== "string" || typeof messaging !== "boolean") return null;
  if (!Array.isArray(hosts) || !hosts.every((h) => typeof h === "string")) return null;
  if (reposHash !== undefined && typeof reposHash !== "string") return null;
  return reposHash === undefined ? { id, name, address, hosts, messaging } : { id, name, address, hosts, messaging, reposHash };
};
const buildAction = (body) => {
  const at = body.signed_at;
  switch (body.action) {
    case "group_set": return m.groupSetAction(groupOf(body.group), at);
    case "group_remove": return m.groupRemoveAction(body.group_id, at);
    case "host_enc_key": return m.hostEncKeyAction(body.host_id, body.host_trust_gen, body.enc_key.alg, b64u(body.enc_key.pub), body.enc_sig, body.retire_previous === true, at);
    default: throw new Error(body.action);
  }
};
// A body no builder writes: another signer's entry (a builder's action is
// drafted for the signer that asks), or a shape outside the builders' inputs
// (`retire_previous: false`, a field of another type or missing, a field
// the action doesn't have, a set out of order).
const unbuildable = (v) =>
  v.entry.body.signer !== "dev-mac" ||
  v.entry.body.retire_previous === false ||
  (v.entry.body.action === "group_set" && groupOf(v.entry.body.group) === null) ||
  (v.entry.body.action === "group_remove" && typeof v.entry.body.group_id !== "string") ||
  v.reason === "unknown_field" ||
  v.reason === "array_not_canonical";
const UNBUILT = [
  "P9_bad_before_signer", "P11_signer_before_removed", "P8_id_missing", "P8_name_number", "P8_hosts_missing", "P8_messaging_missing",
  "P8_messaging_string", "P8_group_string", "P8_hosts_unsorted", "P8_hosts_duplicate", "P8_unknown_field", "P9_remove_with_group",
  "P9_set_by_service", "P9_set_by_recovery", "P9_set_by_phone", "EK8_retire_false",
];
check("device list: the builders reproduce the vectors; check_change advises on a new group beside 64 live ones and a reused key; change_advisories on an early second rotation", () => {
  let built = 0;
  let refusedByBuilder = 0;
  let full = 0;
  let advised = 0;
  const unbuilt = [];
  for (const v of chained.filter((x) => BUILT.includes(x.entry.body.action))) {
    const body = v.entry.body;
    if (unbuildable(v)) {
      unbuilt.push(v.label);
      continue;
    }
    // A shape the verifier refuses by itself is the builder's refusal too.
    if (["bad_group", "malformed", "wrong_alg"].includes(v.reason)) {
      throwsCode(() => buildAction(body), v.reason);
      refusedByBuilder++;
      continue;
    }
    const log = logAfter(v.chain);
    const action = buildAction(body);
    built++;
    eq(log.draftEntry("dev-mac", body.signed_at, action), v.jcs, v.label);
    const advice = log.checkChange(action, body.signed_at);
    // A group that isn't live, beside 64 live ones.
    const newAtTheLimit = body.action === "group_set" && log.groups().length === 64 && log.group(body.group.id) === null;
    if (newAtTheLimit) full++;
    eq(advice, newAtTheLimit ? { type: "groups_full" } : v.reason === "enc_key_reused" ? { type: "enc_key_reused" } : null, `${v.label} check_change`);
    if (v.reason === "too_many_groups") eq(advice, { type: "groups_full" }, v.label);
    // change_advisories: check_change's refusal, else previous_key_window
    // for a host_enc_key of a host whose previous key isn't retired and was
    // replaced by an entry signed less than 24 h before.
    const keysOf = body.action === "host_enc_key" && advice === null ? log.hostEncKey(body.host_id) : null;
    const previous = keysOf && keysOf.previous && !keysOf.previous.retired ? keysOf.previous : null;
    const replacedAt = previous ? [...mlog.log.map((x) => x.label), ...v.chain].map((l) => byLabel[l].entry.body).find((b) => b.seq === previous.replacedAtSeq).signed_at : null;
    const window = previous && body.signed_at < replacedAt + 86400000 ? [{ type: "previous_key_window", hostId: body.host_id, previousEncKid: previous.key.encKid, replacedAtSeq: previous.replacedAtSeq, replacedSignedAt: replacedAt }] : [];
    eq(log.changeAdvisories(action, body.signed_at), { refusal: advice, advisories: window }, `${v.label} change_advisories`);
    advised += window.length;
  }
  // A new group beside 64: the one the verifier refuses for it, and the
  // one it refuses for its address first; one that follows a removal is let
  // through.
  eq(full, 2);
  // Every vector of the three actions reproduces through its builder, but
  // those no builder writes and the shapes the builder itself refuses.
  eq(unbuilt, UNBUILT);
  if (built < 100 || refusedByBuilder < 20) throw new Error(`${built} built, ${refusedByBuilder} refused by the builder`);
  if (advised < 1) throw new Error(`${advised} advised`);
});
check("device list: shapes the verifier refuses by itself", () => {
  const good = () => ({ id: GROUPS[0], name: "Atem", address: "atem", hosts: ["host-b", "host-a", "host-b"], messaging: true });
  // A group's hosts are a set, in any order.
  const built = `{"action":"group_set","group":{"address":"atem","hosts":["host-a","host-b"],"id":"${GROUPS[0]}","messaging":true,"name":"Atem"}}`;
  eq(m.groupSetAction(good(), 1), built);
  eq(m.groupSetAction({ ...good(), reposHash: null }, 1), built, "no repos");
  const edits = [
    (p) => (p.id = p.id.toUpperCase()),
    (p) => (p.id = "atem"),
    (p) => (p.name = ""),
    (p) => (p.name = "a\nb"),
    (p) => (p.address = "astation"),
    (p) => (p.address = "AStation"),
    (p) => (p.address = "a_b"),
    (p) => (p.hosts = ["Not an id"]),
    (p) => (p.reposHash = "AB".repeat(32)),
    (p) => (p.reposHash = "ab".repeat(31)),
  ];
  for (const [i, edit] of edits.entries()) {
    const group = good();
    edit(group);
    const e = throwsCode(() => m.groupSetAction(group, 1), "bad_group");
    eq(e.code, "membership_invalid", `edit ${i}`);
  }
  // A group is exactly its fields.
  throwsCode(() => m.groupSetAction({ ...good(), ops: ["message"] }, 1), "malformed");
  throwsCode(() => m.groupSetAction({ ...good(), messaging: "true" }, 1), "malformed");
  throwsCode(() => m.groupSetAction("atem", 1), "malformed");
  throwsCode(() => m.groupRemoveAction("atem", 1), "bad_group");
  throwsCode(() => m.groupRemoveAction(GROUPS[0].toUpperCase(), 1), "bad_group");
  eq(m.groupRemoveAction(GROUPS[0], 1), `{"action":"group_remove","group_id":"${GROUPS[0]}"}`);
  const ek = byLabel.EK7_set.entry.body;
  throwsCode(() => m.hostEncKeyAction("host-a", 1, "ed25519", unhex(keys["host-a"].host_key.pub_hex), ek.enc_sig, false, 1), "wrong_alg");
  throwsCode(() => m.hostEncKeyAction("host-a", 1, "x25519", b64u(ek.enc_key.pub), "AAAA", false, 1), "malformed");
  throwsCode(() => m.hostEncKeyAction("host-a", 1, "x25519", b64u(ek.enc_key.pub), `${ek.enc_sig}=`, false, 1), "malformed");
});
// The address an app gives a group (designs/groups.md §2; the vectors'
// `addresses`): through the export, and the log's own form, which passes
// its live groups' addresses.
check("device list: an address is made from a name", () => {
  if (mlog.addresses.length < 18) throw new Error(`${mlog.addresses.length} cases`);
  for (const c of mlog.addresses) eq(m.groupAddressFromName(c.name, c.taken), c.address, str(c.name));
  // P8_set's group has the address `atem`.
  const log = logAfter(["P7_add_host_b", "P8_set"]);
  eq(log.groupAddress("Atem"), "Atem-2");
  eq(log.groupAddress("Truck and Genie"), "Truck-and-Genie");
  eq(log.groupAddress("Atem"), m.groupAddressFromName("Atem", ["atem"]));
});
// A service scope's `groups` are group ids (the SV7* vectors): the
// builder writes their bodies and refuses what the verifier refuses, and the
// log reads the grant back.
check("device list: a service scope lists group ids", () => {
  let built = 0;
  let refused = 0;
  for (const v of chained.filter((x) => x.label.startsWith("SV7_"))) {
    // A set out of order: the builder sorts what it is given.
    if (v.reason === "array_not_canonical") continue;
    const body = v.entry.body;
    const scope = { hosts: body.scope.hosts, ops: body.scope.ops };
    if (body.scope.groups !== undefined) scope.groups = body.scope.groups;
    if (body.scope.sessions !== undefined) scope.sessions = body.scope.sessions;
    if (v.reason !== undefined) {
      refused++;
      throwsCode(() => m.serviceSetRolesAction(body.device_id, scope, body.expires_at, body.signed_at), v.reason);
      continue;
    }
    built++;
    const log = logL();
    eq(log.draftEntry("dev-mac", body.signed_at, m.serviceSetRolesAction(body.device_id, scope, body.expires_at, body.signed_at)), v.jcs, v.label);
    eq(log.extend([entry(v.label)], NOW).stop, null, v.label);
    eq(log.serviceGrant("svc-discord").scope, { hosts: scope.hosts, groups: scope.groups ?? null, sessions: scope.sessions ?? null, ops: scope.ops }, v.label);
  }
  eq([built, refused], [3, 5]);
});
// What a host replays from an entry: its effects.
check("device list: the effects name a group set or removed and a host's key", () => {
  const effects = (label) => {
    const r = logAfter(byLabel[label].chain).evaluate([entry(label)], NOW);
    eq(r.stop, null, label);
    return r.effects.map((e) => str(sorted(e)));
  };
  const has = (label, effect) => {
    if (!effects(label).includes(str(sorted(effect)))) throw new Error(`${label}: ${effects(label)}`);
  };
  has("P8_set", { type: "group_set", groupId: GROUPS[0] });
  has("P10_remove", { type: "group_removed", groupId: GROUPS[0] });
  has("EK9_rotate_retire", { type: "host_enc_key_set", hostId: "host-a", retirePrevious: true });
});
check("device list: verifyHostEncSig binds every field of a host's enc_sig", () => {
  const ek = byLabel.EK7_set.entry.body;
  const hostA = ["ed25519", unhex(keys["host-a"].host_key.pub_hex)];
  const verify = (host, account, genesis, hostId, gen, key, sig) => m.verifyHostEncSig(...host, account, genesis, hostId, gen, key.alg, key.raw, sig);
  const key = encKeyOf(ek.enc_key);
  eq(verify(hostA, ACCOUNT, GENESIS, "host-a", 1, key, ek.enc_sig), true);
  eq(verify(["ed25519", unhex(keys["host-b"].host_key.pub_hex)], ACCOUNT, GENESIS, "host-a", 1, key, ek.enc_sig), false, "another host's key");
  eq(verify(hostA, "acct-other", GENESIS, "host-a", 1, key, ek.enc_sig), false, "account");
  eq(verify(hostA, ACCOUNT, "00".repeat(32), "host-a", 1, key, ek.enc_sig), false, "genesis");
  eq(verify(hostA, ACCOUNT, GENESIS, "host-b", 1, key, ek.enc_sig), false, "host id");
  eq(verify(hostA, ACCOUNT, GENESIS, "host-a", 2, key, ek.enc_sig), false, "generation");
  eq(verify(hostA, ACCOUNT, GENESIS, "host-a", 1, encKeyOf(byLabel.EK8_rotate.entry.body.enc_key), ek.enc_sig), false, "key");
  eq(verify(["p256", unhex(keys["dev-mac"].auth.pub_hex)], ACCOUNT, GENESIS, "host-a", 1, key, ek.enc_sig), false, "a P-256 host key");
  eq(verify(hostA, ACCOUNT, GENESIS, "host-a", 1, { alg: "ed25519", raw: key.raw }, ek.enc_sig), false, "an Ed25519 enc_key");
  eq(verify(hostA, ACCOUNT, "not hex", "host-a", 1, key, ek.enc_sig), false, "a malformed genesis");
  eq(verify(hostA, ACCOUNT, GENESIS, "host-a", 1, key, "AAAA"), false, "a short signature");
  // Inputs no key, generation or algorithm can be: false, never a throw.
  eq(verify(["rsa", hostA[1]], ACCOUNT, GENESIS, "host-a", 1, key, ek.enc_sig), false, "an unknown host alg");
  eq(verify(hostA, ACCOUNT, GENESIS, "host-a", 1, { alg: "rsa", raw: key.raw }, ek.enc_sig), false, "an unknown enc alg");
  for (const gen of [-1, 1.5, 2 ** 53]) eq(verify(hostA, ACCOUNT, GENESIS, "host-a", gen, key, ek.enc_sig), false, `generation ${gen}`);
  // Every enc_sig of the vectors whose binding fields parse (they carry
  // enc_sig_input_hex) verifies under the host key of its generation, but the bad one.
  for (const v of chained.filter((x) => x.enc_sig_input_hex !== undefined)) {
    const b = v.entry.body;
    const host = ["ed25519", unhex(keys[hostKeyName(b.host_id, b.host_trust_gen)].host_key.pub_hex)];
    eq(verify(host, ACCOUNT, GENESIS, b.host_id, b.host_trust_gen, encKeyOf(b.enc_key), b.enc_sig), v.reason !== "bad_enc_sig", v.label);
  }
});

// -------------------------------------------- the verifier's own inventory
// r9-vectors-delegated-wire's `verifier`: what this binding's verifier
// reports about itself (session-v1 R9.2 "How a verifier reports itself";
// Atem's proposal, for Astation's agreement): version 3, the fourteen
// actions, sorted by bytes, each once; every action the membership-log
// vectors sign is one of them, but the unknown action of the U* vectors.
const wireShapes = load("r9-vectors-delegated-wire");
check("verifier inventory: version and known actions (R9.2)", () => {
  const ours = m.verifierInventory();
  same(ours, wireShapes.verifier, "this binding's verifier");
  eq(ours.version, 3);
  eq(ours.actions.length, 14);
  const bytes = (s) => Buffer.from(s, "utf8");
  for (let i = 1; i < ours.actions.length; i++) {
    if (Buffer.compare(bytes(ours.actions[i - 1]), bytes(ours.actions[i])) >= 0) throw new Error(`not sorted at ${ours.actions[i]}`);
  }
  const unknown = ["group_archive", "Group-Archive"];
  for (const v of [...mlog.log, ...mlog.others]) {
    const action = v.entry.body.action;
    if (ours.actions.includes(action) === unknown.includes(action)) throw new Error(`${v.label}: ${action}`);
  }
  for (const a of BUILT) if (!ours.actions.includes(a)) throw new Error(`${a} isn't listed`);
});

// ---------------------------- the device check's requirement of each body
// r9-vectors-required-verifier (session-v1 R9.2 "The device check's
// helper"; designs/groups.md §9): each unsigned body's requirement, or its
// refusal as membership/membership_invalid with the case's reason.
const requirements = load("r9-vectors-required-verifier").cases;
check("required verifier: the cases", () => eq(requirements.length, 58));
for (const value of requirements) {
  check(`required verifier: ${value.label}`, () => {
    if (value.reject) {
      const e = throwsCode(() => m.membershipRequiredVersion(value.body_json), value.reason);
      eq(e.kind, "membership", "kind");
      eq(e.code, "membership_invalid", "code");
      eq(e.detail, value.reason, "reason");
      eq(e.index === undefined, true, "index");
    } else {
      const actual = m.membershipRequiredVersion(value.body_json);
      const expected = value.requirement;
      same(actual == null ? null : { action: actual.action, minimum_version: actual.minimumVersion }, expected);
    }
  });
}

// ------------------------------------------- a member's verifier report
// r9-vectors-verifier-report (session-v1 R9.2 "How a verifier reports
// itself"; agreed for implementation on Astation #101): each challenge read
// or refused; each report verified, or refused with kind report and its
// code; each builder case as a VerifierReportRequest (its body but the
// process, which is this instance's); the immutable request's finishes,
// signed here with Node's crypto (another body, another member: refused);
// and a bot's synchronous signature with its own key.
const vrep = load("r9-vectors-verifier-report");
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
// A P-256 r||s with S low, as a report carries it.
const lowS = (sig) => {
  const s = BigInt(`0x${hex(sig.slice(32))}`);
  if (s <= P256_N / 2n) return sig;
  return new Uint8Array([...sig.slice(0, 32), ...unhex((P256_N - s).toString(16).padStart(64, "0"))]);
};
// A signature by a test key (`<name>/<part>`) over `input`.
const signWith = (name, input) => {
  const [keyName, part] = name.split("/");
  const k = keys[keyName][part];
  if (k.alg === "ed25519") {
    const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(k.secret_hex, "hex")]);
    return new Uint8Array(nodeSign(null, input, createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" })));
  }
  const pub = Buffer.from(k.pub_hex, "hex");
  const jwk = {
    kty: "EC",
    crv: "P-256",
    d: Buffer.from(k.secret_hex, "hex").toString("base64url"),
    x: pub.subarray(1, 33).toString("base64url"),
    y: pub.subarray(33).toString("base64url"),
  };
  const key = createPrivateKey({ key: jwk, format: "jwk" });
  return lowS(new Uint8Array(nodeSign("sha256", input, { key, dsaEncoding: "ieee-p1363" })));
};
// L, the case's chain (the file's entries), then its freeze carriage.
const vrepLog = (c) => {
  const now = { wallMs: c.now_ms, monoMs: 1000, bootId: "boot-1" };
  const chain = c.chain.map((label) => str(vrep.entries.find((e) => e.label === label).entry));
  const log = m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, ...chain], now);
  if (c.freeze !== undefined) log.extend([entry(c.freeze)], now);
  return log;
};
const vrepOut = (v) => ({
  signer: v.signer,
  kind: v.kind,
  slot: v.slot,
  process: v.process,
  connection: v.connection,
  head: head(v.head),
  at_head: v.atHead,
  inventory: { version: v.inventory.version, actions: v.inventory.actions },
  expires_at: v.expiresAt,
});
const reportError = (f, code) => {
  const e = throwsCode(f, code);
  eq(e.kind, "report", "kind");
  eq(e.code, code, "code");
};
check("verifier report: challenges", () => {
  for (const c of vrep.challenges) {
    if (c.fields === undefined) {
      reportError(() => m.parseVerifierReportChallenge(c.text), c.code);
      continue;
    }
    const r = m.parseVerifierReportChallenge(c.text);
    same({ signer: r.signer, slot: r.slot, origin: r.origin, connection: r.connection, nonce: r.nonce, issued_at: r.issuedAt, expires_at: r.expiresAt }, c.fields, c.label);
  }
  const fresh = (origin) => m.parseVerifierReportChallenge(m.verifierReportChallenge("member:dev-phone", "astation-ios", origin, 3, 1793264000000, 1793264030000));
  const [one, two] = [fresh("https://Station-Dev.agora.build/"), fresh("https://station-dev.agora.build")];
  eq(one.origin, "https://station-dev.agora.build", "the Station normalized");
  if (one.nonce === two.nonce) throw new Error("a fresh nonce each time");
  reportError(() => m.verifierReportChallenge("member:dev-phone", "astation-ios", "https://station-dev.agora.build", 3, 1793264000000, 1793264030001), "malformed");
});
check("verifier report: reports", () => {
  for (const c of [...vrep.valid, ...vrep.invalid]) {
    const verify = () => m.verifyVerifierReport(vrepLog(c), c.report, str(c.challenge), c.now_ms);
    if (c.expect !== undefined) same(vrepOut(verify()), c.expect, c.label);
    else reportError(verify, c.code);
  }
  // Among them: a native whose roles changed, a recovery still waiting, and
  // a high-S P-256 signature.
  const byCase = Object.fromEntries([...vrep.valid, ...vrep.invalid].map((c) => [c.label, c]));
  eq(byCase.native_after_set_roles.expect.at_head, false, "native_after_set_roles");
  eq(byCase.pending_recovery_subject.code, "unknown_signer", "pending_recovery_subject");
  eq(byCase.high_s_signature.code, "bad_signature", "high_s_signature");
});
check("verifier report: the builder", () => {
  for (const c of [...vrep.builder, ...vrep.request]) {
    const build = () => new m.VerifierReportRequest(vrepLog(c), str(c.challenge), c.signer, c.slot, c.station, "key", c.now_ms);
    if (c.body_but_process === undefined) {
      reportError(build, c.code);
      continue;
    }
    const body = JSON.parse(build().bodyJson());
    eq(body.process, m.verifierReportProcess(), `${c.label}: this instance's process`);
    delete body.process;
    same(body, c.body_but_process, c.label);
  }
});
check("verifier report: the immutable request", () => {
  for (const c of vrep.request) {
    const log = vrepLog(c);
    const request = (challenge, slot) => new m.VerifierReportRequest(log, str(challenge), c.signer, slot, c.station, c.key, c.now_ms);
    const held = request(c.challenge, c.slot);
    const body = held.bodyJson();
    const sr = held.signRequest();
    eq(sr.purpose, c.sign_request.purpose, "purpose");
    eq(sr.freshConfirmation, false, "no confirmation");
    eq(sr.label, c.sign_request.label, "label");
    eq(sr.keyId, c.key, "key");
    eq(sr.bodyJson, body, "the held body shown");
    eq(hex(sr.input), hex(m.encodeFields([utf8(sr.label), utf8(body)])), "input");
    for (const f of c.finishes) {
      const input = f.over === "held" ? sr.input : request({ ...c.challenge, slot: f.over.slot }, f.over.slot).signRequest().input;
      const sig = signWith(f.signed_with, input);
      if (f.code === undefined) eq(held.finish(sig), `{"body":${body},"sig":"${Buffer.from(sig).toString("base64url")}"}`, `${c.label} ${f.label}`);
      else reportError(() => held.finish(sig), f.code);
    }
    eq(held.bodyJson(), body, "the held body never changes");
  }
});
check("verifier report: a bot signs with its own key", () => {
  const c = vrep.request.find((r) => r.signer.startsWith("service:"));
  const store = new m.SoftwareKeyStore();
  store.insertEd25519(c.key, unhex(keys["svc-discord"].auth.secret_hex));
  store.insertP256("dev-phone/auth", unhex(keys["dev-phone"].auth.secret_hex));
  const log = vrepLog(c);
  const sign = (key) => m.signVerifierReport(store, log, str(c.challenge), c.signer, c.slot, c.station, key, c.now_ms);
  const v = m.verifyVerifierReport(log, sign(c.key), str(c.challenge), c.now_ms);
  eq(v.kind, "service", "kind");
  eq(v.process, m.verifierReportProcess(), "process");
  reportError(() => sign("dev-phone/auth"), "bad_signature");
});

// ------------------------------------------- a manager's signer report
// r9-vectors-signer-report (host-work-v1 §11.1 "The signer report"; Astation
// #114 item 4): each challenge read or refused; each report verified with
// its exported records and roster (v2), or refused with kind report and its
// code; each builder case as a SignerReportRequest (its body but the process
// and the roster's hash, which are this instance's: the hash recomputed
// here over the case's roster and this instance's process); the immutable
// request's finishes, signed here with Node's crypto (another body, another
// member: refused); and the synchronous signer with a software key.
const srep = load("r9-vectors-signer-report");
// A builder case's journal: its roster the file's ids, then this instance's
// own process when the case's own_process says so.
const srepJournal = (c) => ({ ...c.journal, processes: [...c.journal.processes, ...(c.own_process ? [m.verifierReportProcess()] : [])] });
// SHA-256(enc(["atem-signer-report-processes-v1", p1…pn])) over the raw ids
// sorted by bytes.
const srepProcessesHash = (ids) => {
  const raw = ids.map((p) => Buffer.from(p, "base64url")).sort(Buffer.compare);
  return createHash("sha256").update(m.encodeFields([utf8("atem-signer-report-processes-v1"), ...raw])).digest("hex");
};
const srepLog = (c) => {
  const now = { wallMs: c.now_ms, monoMs: 1000, bootId: "boot-1" };
  const chain = c.chain.map((label) => str(srep.entries.find((e) => e.label === label).entry));
  const log = m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, ...chain], now);
  if (c.freeze !== undefined) log.extend([entry(c.freeze)], now);
  return log;
};
const recoveryOut = (r) => ({
  generation: r.generation,
  plan_id: r.planId,
  candidate_feed_id: r.candidateFeedId,
  source_hash: r.sourceHash,
  evidence_hash: r.evidenceHash,
});
const recoveryIn = (r) => ({
  generation: r.generation,
  planId: r.plan_id,
  candidateFeedId: r.candidate_feed_id,
  sourceHash: r.source_hash,
  evidenceHash: r.evidence_hash,
});
const srepOut = (v) => ({
  signer: v.signer,
  slot: v.slot,
  process: v.process,
  connection: v.connection,
  head: head(v.head),
  at_head: v.atHead,
  recovery: recoveryOut(v.recovery),
  journal: {
    id: v.journal.id,
    since: v.journal.since,
    revision: v.journal.revision,
    records: v.journal.records,
    records_hash: v.journal.recordsHash,
    drafts: v.journal.drafts,
    drafts_hash: v.journal.draftsHash,
    processes: v.journal.processes,
    processes_hash: v.journal.processesHash,
  },
  records: v.records,
  processes: v.processes,
});
check("signer report: challenges", () => {
  for (const c of srep.challenges) {
    if (c.fields === undefined) {
      reportError(() => m.parseSignerReportChallenge(c.text), c.code);
      continue;
    }
    const r = m.parseSignerReportChallenge(c.text);
    same(
      { signer: r.signer, slot: r.slot, origin: r.origin, connection: r.connection, nonce: r.nonce, issued_at: r.issuedAt, expires_at: r.expiresAt, recovery: recoveryOut(r.recovery) },
      c.fields,
      c.label,
    );
  }
  const recovery = recoveryIn(srep.challenges[0].fields.recovery);
  const fresh = (origin) => m.parseSignerReportChallenge(m.signerReportChallenge("member:dev-phone", "astation-ios", origin, 3, 1793264000000, 1793264030000, recovery));
  const [one, two] = [fresh("https://Station-Dev.agora.build/"), fresh("https://station-dev.agora.build")];
  eq(one.origin, "https://station-dev.agora.build", "the Station normalized");
  same(recoveryOut(one.recovery), srep.challenges[0].fields.recovery, "the recovery echoed");
  if (one.nonce === two.nonce) throw new Error("a fresh nonce each time");
  reportError(() => m.signerReportChallenge("member:dev-phone", "astation-ios", "https://station-dev.agora.build", 3, 1793264000000, 1793264030000, { ...recovery, generation: "07" }), "malformed");
  reportError(() => m.signerReportChallenge("service:svc-discord", "astation-ios", "https://station-dev.agora.build", 3, 1793264000000, 1793264030000, recovery), "malformed");
});
check("signer report: reports", () => {
  for (const c of [...srep.valid, ...srep.invalid]) {
    const verify = () => m.verifySignerReport(srepLog(c), c.report, str(c.challenge), c.exported, c.exported_processes, c.now_ms);
    if (c.expect !== undefined) same(srepOut(verify()), c.expect, c.label);
    else reportError(verify, c.code);
  }
  // Among them: a body in signing with no saved signature, a high S.
  const byCase = Object.fromEntries([...srep.valid, ...srep.invalid].map((c) => [c.label, c]));
  eq(byCase.records_possibly_signed.code, "records_mismatch", "records_possibly_signed");
  eq(byCase.not_a_manager.code, "not_a_manager", "not_a_manager");
  eq(byCase.high_s_signature.code, "bad_signature", "high_s_signature");
  eq(byCase.processes_own_absent.code, "processes_mismatch", "processes_own_absent");
  eq(byCase.v1_report.code, "malformed", "v1_report");
});
check("signer report: the builder", () => {
  for (const c of [...srep.builder, ...srep.request]) {
    const build = () => new m.SignerReportRequest(srepLog(c), str(c.challenge), c.signer, c.slot, c.station, srepJournal(c), "key", c.now_ms);
    if (c.body_but_process === undefined) {
      reportError(build, c.code);
      continue;
    }
    const body = JSON.parse(build().bodyJson());
    eq(body.process, m.verifierReportProcess(), `${c.label}: this instance's process`);
    eq(body.journal.processes_hash, srepProcessesHash(srepJournal(c).processes), `${c.label}: the roster's hash`);
    delete body.process;
    delete body.journal.processes_hash;
    same(body, c.body_but_process, c.label);
  }
});
check("signer report: the plan predicate", () => {
  // signerReportPlanRecord: {type: "in_plan"} or {type: "not_in_plan",
  // reason}, or kind report with its code; every reason among them.
  const reasons = new Set();
  for (const c of srep.plan_predicate) {
    const judge = () => m.signerReportPlanRecord(srepLog(c), c.body, c.member, c.origin);
    if (c.code !== undefined) {
      reportError(judge, c.code);
      continue;
    }
    const want = c.in_plan ? { type: "in_plan" } : { type: "not_in_plan", reason: c.reason };
    same(judge(), want, c.label);
    if (!c.in_plan) reasons.add(c.reason);
  }
  same([...reasons].sort(), ["another_account", "another_genesis", "another_origin", "another_signer"], "every reason");
});
check("signer report: the immutable request", () => {
  for (const c of srep.request) {
    const log = srepLog(c);
    const request = (challenge, slot) => new m.SignerReportRequest(log, str(challenge), c.signer, slot, c.station, srepJournal(c), c.key, c.now_ms);
    const held = request(c.challenge, c.slot);
    const body = held.bodyJson();
    const sr = held.signRequest();
    eq(sr.purpose, c.sign_request.purpose, "purpose");
    eq(sr.freshConfirmation, true, "a fresh confirmation");
    eq(sr.label, c.sign_request.label, "label");
    eq(sr.keyId, c.key, "key");
    eq(sr.bodyJson, body, "the held body shown");
    eq(hex(sr.input), hex(m.encodeFields([utf8(sr.label), utf8(body)])), "input");
    for (const f of c.finishes) {
      const input = f.over === "held" ? sr.input : request({ ...c.challenge, slot: f.over.slot }, f.over.slot).signRequest().input;
      const sig = signWith(f.signed_with, input);
      if (f.code === undefined) eq(held.finish(sig), `{"body":${body},"sig":"${Buffer.from(sig).toString("base64url")}"}`, `${c.label} ${f.label}`);
      else reportError(() => held.finish(sig), f.code);
    }
    eq(held.bodyJson(), body, "the held body never changes");
  }
});
check("signer report: the synchronous signer, with a software key", () => {
  const c = srep.request.find((r) => r.signer === "member:dev-phone");
  const store = new m.SoftwareKeyStore();
  store.insertP256("dev-phone/auth", unhex(keys["dev-phone"].auth.secret_hex));
  store.insertP256("dev-mac/auth", unhex(keys["dev-mac"].auth.secret_hex));
  const log = srepLog(c);
  const sign = (key) => m.signSignerReport(store, log, str(c.challenge), c.signer, c.slot, c.station, srepJournal(c), key, c.now_ms);
  const records = ["phone_revoke", "phone_interrupt", "phone_plain_revoke"].map((l) => m.canonicalJson(str(srep.records.find((r) => r.label === l).record)));
  const roster = srepJournal(c).processes;
  const v = m.verifySignerReport(log, sign(c.key), str(c.challenge), records, roster, c.now_ms);
  eq(v.process, m.verifierReportProcess(), "process");
  eq(v.journal.records, 3, "records");
  eq(v.journal.processes, roster.length, "processes");
  if (!v.processes.includes(m.verifierReportProcess())) throw new Error("its own process in the verified roster");
  reportError(() => m.verifySignerReport(log, sign(c.key), str(c.challenge), records, [m.verifierReportProcess()], c.now_ms), "processes_mismatch");
  reportError(() => sign("dev-mac/auth"), "bad_signature");
});

// ------------------------------------- a manager's Station binding proof
// r9-vectors-station-binding (delegated host-work III.5 (b); Atem's answer
// on #120 comment 7207827118): Astation's three posted examples through the
// encoding exports (each challenge read, its digest, both signatures); each
// challenge read or refused, and a Station's fresh one; each proof verified,
// or refused with kind report and its code; each builder case as a
// StationBindingRequest (its body the challenge); the immutable request's
// finishes, signed here with Node's crypto (another body, another member:
// refused); and the synchronous signer with a software key.
const sbind = load("r9-vectors-station-binding");
const sbindLog = (c) => {
  const now = { wallMs: c.now_ms, monoMs: 1000, bootId: "boot-1" };
  const chain = c.chain.map((label) => str(sbind.entries.find((e) => e.label === label).entry));
  const log = m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, ...chain], now);
  if (c.freeze !== undefined) log.extend([entry(c.freeze)], now);
  return log;
};
const sbindExpected = (e) =>
  e.type === "never_bound" ? { state: "never_bound" } : { state: e.type, binding_id: e.bindingId, version: e.version, owner: e.owner };
const sbindChallenge = (c) => ({
  type: "atem-station-binding",
  v: 1,
  action: c.action,
  origin: c.origin,
  issuer: c.issuer,
  subject: c.subject,
  auth_time: c.authTime,
  account_id: c.accountId,
  genesis_hash: c.genesisHash,
  head: head(c.head),
  signer: c.signer,
  expected_binding: sbindExpected(c.expectedBinding),
  nonce: c.nonce,
  issued_at: c.issuedAt,
  expires_at: c.expiresAt,
});
const sbindOut = (v) => ({
  action: v.action,
  signer: v.signer,
  head: head(v.head),
  at_head: v.atHead,
  account_id: v.accountId,
  genesis_hash: v.genesisHash,
  issuer: v.issuer,
  subject: v.subject,
  auth_time: v.authTime,
  expected_binding: sbindExpected(v.expectedBinding),
  nonce: v.nonce,
  expires_at: v.expiresAt,
});
const sbindClaims = (e) => ({ issuer: e.issuer, subject: e.subject, authTime: e.auth_time });
check("station binding: Astation's examples", () => {
  for (const c of sbind.external.cases) {
    same(sbindChallenge(m.parseStationBindingChallenge(str(c.challenge))), c.challenge, c.challenge.action);
    const body = utf8(m.canonicalJson(str(c.challenge)));
    eq(createHash("sha256").update(m.signingInput("station_binding", body)).digest("hex"), c.signing_input_sha256, `${c.challenge.action}: digest`);
    for (const k of sbind.external.public_keys) {
      const sig = b64u(c[`${k.alg}_sig`]);
      m.verifySignature(k.alg, b64u(k.pub), "station_binding", body, sig);
      throwsCode(() => m.verifySignature(k.alg, b64u(k.pub), "signer_report", body, sig), "bad_signature");
    }
  }
});
check("station binding: challenges", () => {
  for (const c of sbind.challenges) {
    if (c.fields === undefined) reportError(() => m.parseStationBindingChallenge(c.text), c.code);
    else same(sbindChallenge(m.parseStationBindingChallenge(c.text)), c.fields, c.label);
  }
  const g = sbind.valid[0].challenge;
  const fresh = (origin, action, expected, expiresAt) =>
    m.stationBindingChallenge(action, origin, sbindClaims(g), g.account_id, g.genesis_hash, g.head, g.signer, expected, g.issued_at, expiresAt);
  const [one, two] = [fresh("https://Station-Dev.agora.build/", "bind", { type: "never_bound" }, g.expires_at), fresh(g.origin, "bind", { type: "never_bound" }, g.expires_at)];
  eq(m.canonicalJson(one), one, "canonical JSON");
  const [a, b] = [m.parseStationBindingChallenge(one), m.parseStationBindingChallenge(two)];
  eq(a.origin, "https://station-dev.agora.build", "the Station normalized");
  if (a.nonce === b.nonce) throw new Error("a fresh nonce each time");
  same({ ...sbindChallenge(a), nonce: g.nonce }, g, "the vectors' bind but its nonce");
  reportError(() => fresh(g.origin, "bind", { type: "never_bound" }, g.expires_at + 1), "malformed");
  reportError(() => fresh(g.origin, "transfer", { type: "never_bound" }, g.expires_at), "malformed");
  reportError(() => fresh(g.origin, "unbind", { type: "bound", bindingId: "bind-0001", version: 1, owner: "ab00000000000000000000000009" }, g.expires_at), "malformed");
});
check("station binding: proofs", () => {
  for (const c of [...sbind.valid, ...sbind.invalid]) {
    const verify = () => m.verifyStationBinding(sbindLog(c), c.proof, str(c.challenge), c.now_ms);
    if (c.expect !== undefined) same(sbindOut(verify()), c.expect, c.label);
    else reportError(verify, c.code);
  }
  const byCase = Object.fromEntries([...sbind.valid, ...sbind.invalid].map((c) => [c.label, c]));
  eq(byCase.demoted_manager.code, "not_a_manager", "demoted_manager");
  eq(byCase.high_s_signature.code, "bad_signature", "high_s_signature");
  eq(byCase.unbind_p256.expect.action, "unbind", "unbind_p256");
});
check("station binding: the builder", () => {
  for (const c of [...sbind.builder, ...sbind.request]) {
    const build = () => new m.StationBindingRequest(sbindLog(c), str(c.challenge), c.signer, c.station, sbindClaims(c.expected), "key", c.now_ms);
    if (c.body_json === undefined) {
      reportError(build, c.code);
      continue;
    }
    const request = build();
    eq(request.bodyJson(), c.body_json, c.label);
    same(sbindChallenge(request.challenge()), c.challenge, `${c.label}: the challenge shown`);
  }
});
check("station binding: the immutable request", () => {
  for (const c of sbind.request) {
    const log = sbindLog(c);
    const request = (challenge) => new m.StationBindingRequest(log, str(challenge), c.signer, c.station, sbindClaims(c.expected), c.key, c.now_ms);
    const held = request(c.challenge);
    const body = held.bodyJson();
    const sr = held.signRequest();
    eq(sr.purpose, c.sign_request.purpose, "purpose");
    eq(sr.freshConfirmation, true, "a fresh confirmation");
    eq(sr.label, c.sign_request.label, "label");
    eq(sr.keyId, c.key, "key");
    eq(sr.bodyJson, body, "the held body shown");
    eq(hex(sr.input), hex(m.encodeFields([utf8(sr.label), utf8(body)])), "input");
    for (const f of c.finishes) {
      const input = f.over === "held" ? sr.input : request({ ...c.challenge, nonce: f.over.nonce }).signRequest().input;
      const sig = signWith(f.signed_with, input);
      if (f.code === undefined) eq(held.finish(sig), `{"body":${body},"sig":"${Buffer.from(sig).toString("base64url")}"}`, `${c.label} ${f.label}`);
      else reportError(() => held.finish(sig), f.code);
    }
    eq(held.bodyJson(), body, "the held body never changes");
  }
});
check("station binding: the synchronous signer, with a software key", () => {
  const c = sbind.request.find((r) => r.signer === "member:dev-phone");
  const store = new m.SoftwareKeyStore();
  store.insertP256("dev-phone/auth", unhex(keys["dev-phone"].auth.secret_hex));
  store.insertP256("dev-mac/auth", unhex(keys["dev-mac"].auth.secret_hex));
  const log = sbindLog(c);
  const sign = (key) => m.signStationBinding(store, log, str(c.challenge), c.signer, c.station, sbindClaims(c.expected), key, c.now_ms);
  const v = m.verifyStationBinding(log, sign(c.key), str(c.challenge), c.now_ms);
  eq(v.atHead, true, "at the head");
  reportError(() => sign("dev-mac/auth"), "bad_signature");
});

// ---------------------------------- delegated host work: control records
// r9-vectors-host-work-control: every record parses and verifies on each of
// its chains as `checks` says (or its parse refuses it, `parse_error`); the
// builders reproduce it byte for byte (a software store, or the signing
// input and a signature: a Station's KMS or WebCrypto); every sequence runs
// through a ControlStateHandle (from its `initial` state when it has one)
// with each step's per-effect results, the standing of its record's
// principal and the parts it touched, and the state it leaves, which loads
// again, whole or from its parts per principal, only for its own device
// list; and a handle never changes, so a failed commit loses no effect.
const ctl = load("r9-vectors-host-work-control");
// The entries the control vectors carry themselves (a second service's
// service_add, SO7), resolved by label in their chains as L's are.
for (const e of ctl.entries) byLabel[e.label] = e;
const ctlByLabel = Object.fromEntries(ctl.records.map((r) => [r.label, r]));
const CONTROL_FIELDS = ["type", "v", "account_id", "genesis_hash", "origin", "feed_id", "principal", "principal_key", "signer", "action", "interrupt_running", "record_id", "issued_at", "about"];
// The typed body of a record's body JSON (null for a body it can't express:
// a field the body doesn't have, or one it requires missing).
const controlBodyOf = (b) => {
  if (!Object.keys(b).every((k) => CONTROL_FIELDS.includes(k))) return null;
  if ([b.origin, b.feed_id, b.principal_key, b.about.integration_id].some((v) => typeof v !== "string")) return null;
  return {
    accountId: b.account_id,
    genesisHash: b.genesis_hash,
    origin: b.origin,
    feedId: b.feed_id,
    principal: b.principal,
    principalKey: b.principal_key,
    signer: b.signer,
    action: b.action,
    interruptRunning: b.interrupt_running === undefined ? null : b.interrupt_running,
    recordId: b.record_id,
    issuedAt: b.issued_at,
    integrationId: b.about.integration_id,
    by: b.about.by,
  };
};
// A test key by name: a member's auth key.
const testKey = (name) => {
  const k = keys[name].auth;
  return { alg: k.alg, pub: unhex(k.pub_hex), secret: unhex(k.secret_hex) };
};
const verdictOf = (chain, got) => {
  if (got.type !== "valid") return { chain, verdict: got.type, reason: got.reason };
  const v = { chain, verdict: "valid", signer: got.signer };
  if (got.keySeq !== null && got.keySeq !== undefined) v.key_seq = got.keySeq;
  return v;
};
check("control records: every record parses and verifies on its chains as the vectors say", () => {
  let verdicts = 0;
  // A service's auth_key: the file's `services` (svc-discord), else the
  // service_add among its own entries (svc-other, SO7).
  const serviceKey = (principal) => {
    const id = principal.slice("service:".length);
    return ctl.services[id]?.auth_key ?? ctl.entries.map((e) => e.entry.body.member).find((x) => x?.device_id === id).auth_key;
  };
  for (const r of ctl.records) {
    const json = str(r.record);
    if (r.parse_error !== undefined) {
      throwsCode(() => m.parseControlRecord(json), r.parse_error);
      throwsCode(() => m.verifyControlRecord(logL(), json), r.parse_error);
      continue;
    }
    same(m.parseControlRecord(json), controlBodyOf(r.record.body), `${r.label} body`);
    const info = m.signedObjectInfo(json);
    eq(info.bodyJcs, r.jcs, r.label);
    eq(hex(info.signingInput), r.signing_input_hex, r.label);
    eq(hex(m.signingInput("host_work_control", utf8(r.jcs))), r.signing_input_hex, r.label);
    if (r.r9_svc !== undefined) {
      const svc = serviceKey(r.record.body.principal);
      eq(m.serviceKeyFingerprint(svc.alg, b64u(svc.pub)), r.r9_svc, r.label);
      eq(r.record.body.principal_key === r.r9_svc, r.checks[0].reason !== "key_mismatch", `${r.label} principal_key`);
    }
    for (const c of r.checks) {
      const log = logAfter(c.chain);
      const got = m.verifyControlRecord(log, json);
      same(verdictOf(c.chain, got), c, `${r.label} on ${c.chain}`);
      if (got.type === "valid") eq(got.head, log.head(), r.label);
      verdicts++;
    }
  }
  if (verdicts < 52) throw new Error(`${verdicts} verdicts`);
});
check("control records: the builders reproduce every record; a body the parse refuses is refused", () => {
  let built = 0;
  const unbuilt = [];
  for (const r of ctl.records) {
    const body = controlBodyOf(r.record.body);
    if (body === null) {
      // An unknown field, or no feed or integration.
      if (!["unknown_field", "malformed"].includes(r.parse_error)) throw new Error(`${r.label}: ${r.parse_error}`);
      unbuilt.push(r.label);
      continue;
    }
    const key = testKey(r.signed_with);
    const store = new m.SoftwareKeyStore();
    if (key.alg === "p256") store.insertP256("k", key.secret);
    else store.insertEd25519("k", key.secret);
    if (r.parse_error !== undefined) {
      throwsCode(() => m.buildControlRecord(store, "k", body), r.parse_error);
      throwsCode(() => m.controlRecordSigningInput(body), r.parse_error);
      continue;
    }
    eq(hex(m.controlRecordSigningInput(body)), r.signing_input_hex, r.label);
    const sig = b64u(r.record.sig);
    if (r.checks[0].reason === "bad_signature") {
      throwsCode(() => m.controlRecordWithSignature(body, key.alg, key.pub, sig), "bad_signature");
      continue;
    }
    const canonical = m.canonicalJson(str(r.record));
    eq(m.controlRecordWithSignature(body, key.alg, key.pub, sig), canonical, r.label);
    eq(m.buildControlRecord(store, "k", body), canonical, r.label);
    built++;
  }
  if (built < 44) throw new Error(`${built} built`);
  eq(unbuilt, ["P3_no_feed", "P4_unknown_field", "P6_no_integration_id"]);
  // A field the body doesn't name (here snake_case) is refused, never dropped.
  throwsCode(() => m.controlRecordSigningInput({ ...controlBodyOf(ctl.records[0].record.body), feed_id: "x" }), "malformed");
});
const controlActionOut = ({ feedId, ...rest }) => (feedId === undefined ? rest : { ...rest, feed_id: feedId });
// An effect as the vectors write it: `why` (O5) only when there is one.
const effectOut = ({ why, ...rest }) => (why === null || why === undefined ? rest : { ...rest, why });
// An applied object as the vectors write it: `why` only when there is one.
const controlAppliedOut = ({ why, actions, effects, ...rest }) => ({
  ...rest,
  effects: effects.map(effectOut),
  actions: actions.map(controlActionOut),
  ...(why === null || why === undefined ? {} : { why }),
});
const ctlPos = (pos) => (pos === undefined ? null : { origin: pos.origin, feedId: pos.feed_id, feedSeq: pos.feed_seq });
// A standing as the vectors write it: `revoked` and `coverage` only when there are.
const controlStandingOf = ({ revoked, interrupted, held, coverage }) => ({
  held,
  interrupted,
  ...(revoked === null ? {} : { revoked }),
  ...(coverage === null ? {} : { coverage: { origin: coverage.origin, feed_id: coverage.feedId } }),
});
const controlPartsOf = (state) => state.principals().map((principal) => ({ principal, partJson: state.part(principal) }));
check("control records: every sequence's per-effect results, standing and state through ControlStateHandle", () => {
  for (const q of ctl.sequences) {
    let state = q.initial === undefined ? new m.ControlStateHandle(logL()) : m.ControlStateHandle.fromJson(logL(), m.canonicalJson(str(q.initial)));
    q.steps.forEach((step, i) => {
      const principal = ctlByLabel[step.record].record.body.principal;
      const t = state.apply(str(ctlByLabel[step.record].record), logAfter(step.chain), ctlPos(step.pos));
      const got = t.applied;
      same(controlAppliedOut(got), step.expect, `${q.label} step ${i + 1}`);
      same(controlStandingOf(t.next.standing(principal)), step.standing, `${q.label} step ${i + 1} standing`);
      const changed = state.part(principal) !== t.next.part(principal);
      same(t.touched, changed ? [principal] : [], `${q.label} step ${i + 1} touched`);
      state = t.next;
    });
    const text = m.canonicalJson(str(q.state));
    eq(state.toJson(), text, q.label);
    eq(m.ControlStateHandle.fromJson(logL(), text).toJson(), text, q.label);
    eq(m.controlStateFromParts(logL(), controlPartsOf(state)).state.toJson(), text, `${q.label} from its parts`);
  }
  // Only its own device list's state, exactly as written.
  const text = m.canonicalJson(str(ctl.sequences[0].state));
  throwsCode(() => m.ControlStateHandle.fromJson(logL(), text.replace('"acct-test-1"', '"acct-other"')), "account_mismatch");
  throwsCode(() => m.ControlStateHandle.fromJson(logL(), text.replace('"v":2', '"v":1')), "unsupported_version");
  // A header the state can't read names no list: malformed, never another
  // list's (whose code would let a host start empty).
  throwsCode(() => m.ControlStateHandle.fromJson(logL(), text.replace(/"genesis_hash":"[0-9a-f]+",/, "")), "malformed");
  throwsCode(() => m.ControlStateHandle.fromJson(logL(), text.replace('"account_id":"acct-test-1",', '"account_id":7,')), "malformed");
  throwsCode(() => m.ControlStateHandle.fromJson(logL(), "["), "malformed");
});
check("control records: a state's parts per principal load in any order, only as written", () => {
  // Q17 holds two services' parts.
  const q = ctl.sequences.find((x) => x.label === "Q17_record_ids_per_principal");
  const state = m.ControlStateHandle.fromJson(logL(), m.canonicalJson(str(q.state)));
  const parts = controlPartsOf(state);
  same(parts.map((p) => p.principal), ["service:svc-discord", "service:svc-other"]);
  for (const part of parts) eq(part.partJson, m.canonicalJson(str(q.state.principals[part.principal])), part.principal);
  eq(m.controlStateFromParts(logL(), [...parts].reverse()).state.toJson(), state.toJson(), "any order");
  eq(m.controlStateFromParts(logL(), []).state.toJson(), new m.ControlStateHandle(logL()).toJson(), "none");
  eq(state.part("service:svc-none"), undefined);
  same(controlStandingOf(state.standing("member:dev-mac")), { held: false, interrupted: false });
  throwsCode(() => m.controlStateFromParts(logL(), [parts[0], parts[0]]), "stored_invalid");
  throwsCode(() => m.controlStateFromParts(logL(), [{ principal: "service:svc-discord", partJson: "{" }]), "malformed");
  // A key that names no service.
  throwsCode(() => m.controlStateFromParts(logL(), [{ principal: "host:host-a", partJson: parts[0].partJson }]), "stored_invalid");
  throwsCode(() => m.controlStateFromParts(logL(), [{ principal: "member:dev-mac", partJson: parts[0].partJson }]), "stored_invalid");
  throwsCode(() => m.controlStateFromParts(logL(), [{ principal: "svc-discord", partJson: parts[0].partJson }]), "stored_invalid");
  // A part names exactly its two fields.
  throwsCode(() => m.controlStateFromParts(logL(), [{ ...parts[0], part_json: parts[0].partJson }]), "malformed");
  // A part whose device list can't be read might be this list's: it fails.
  throwsCode(() => m.controlStateFromParts(logL(), [{ principal: "service:svc-other", partJson: parts[1].partJson.replace(ctl.genesis_hash, "zz") }]), "stored_invalid");
  // Each part names its device list: another list's (an earlier pairing's
  // leftovers) is skipped and reported for deletion, this list's loads.
  const otherAccount = { principal: "service:svc-discord", partJson: parts[0].partJson.replace('"acct-test-1"', '"acct-other"') };
  const otherGenesis = { principal: "service:svc-other", partJson: parts[1].partJson.replace(ctl.genesis_hash, "11".repeat(32)) };
  const mixed = m.controlStateFromParts(logL(), [otherGenesis, parts[0]]);
  same(mixed.foreign, ["service:svc-other"]);
  same(mixed.state.principals(), ["service:svc-discord"]);
  eq(mixed.state.part("service:svc-discord"), parts[0].partJson);
  const foreign = m.controlStateFromParts(logL(), [otherAccount, otherGenesis]);
  same(foreign.foreign, ["service:svc-discord", "service:svc-other"]);
  eq(foreign.state.toJson(), new m.ControlStateHandle(logL()).toJson());
});
check("control records: a failed commit loses no effect (apply leaves its handle as it was)", () => {
  const state = new m.ControlStateHandle(logL());
  const before = state.toJson();
  const record = str(ctlByLabel.S5_revoke_interrupt.record);
  const pos = ctlPos({ origin: ctl.stations.A.origin, feed_id: ctl.stations.A.feed_id, feed_seq: 1 });
  const first = state.apply(record, logL(), pos);
  eq(first.applied.actions.length, 2);
  // The caller's transaction failed: apply again to the handle it kept.
  eq(state.toJson(), before);
  const again = state.apply(record, logL(), pos);
  same(again.applied, first.applied, "the same results and actions");
  eq(again.next.toJson(), first.next.toJson());
  // Committed: the next state goes on, and the record is a duplicate.
  eq(again.next.apply(record, logL(), pos).applied.result, "duplicate");
  // A position names its Station's origin too.
  throwsCode(() => state.apply(record, logL(), { feedId: ctl.stations.A.feed_id, feedSeq: 1 }), "malformed");
});

// ------------------------------- delegated host work: the Station's side
// r9-control-ack-*: every acknowledgment fixture through AckLedgerHandle as
// a Station persists it (each call's next state committed before the
// reports go, adopted after; restarts reload the committed state; replicas
// serialized); a call never changes its handle; the relay builders and
// readers agree; the Portal's statuses in their classes.
const canon = (v) => m.canonicalJson(str(v));
const intentOut = (i) => ({
  not_before: i.notBefore,
  report:
    i.report.type === "revocation_applied"
      ? { kind: "revocation_applied", integration_id: i.report.integrationId, host: i.report.host, record_id: i.report.recordId }
      : { kind: "revoked", integration_id: i.report.integrationId, outcome: i.report.outcome, pending_hosts: i.report.pendingHosts },
  report_id: i.reportId,
});
const alertOut = (a) =>
  a.type === "report_refused"
    ? { kind: "report_refused", report_id: a.reportId }
    : a.type === "reporting_stopped"
      ? { kind: "reporting_stopped", client_id: a.clientId }
      : { kind: "reports_dropped", client_id: a.clientId, dropped: a.dropped };
const linkOf = (l) => ({ accountId: l.account_id, genesisHash: l.genesis_hash, hostId: l.host_id, hostTrustGen: l.host_trust_gen, connectionId: l.connection_id });
const ctlRecord = (label) => str(ctlByLabel[label].record);
const ACKS = readdirSync(fixturesDir)
  .filter((n) => n.startsWith("r9-control-ack-") && n.endsWith(".json"))
  .map((n) => n.slice(0, -5))
  .sort();
for (const name of ACKS) {
  check(`Station acks: ${name} through AckLedgerHandle`, () => {
    eq(ACKS.length, 8, "the acknowledgment fixtures");
    const f = load(name);
    const setup = f.setup;
    const st = setup.station;
    let ledger = new m.AckLedgerHandle(st.origin, st.account_id, st.genesis_hash);
    let committed = ledger.toJson();
    let now = setup.station_now_ms;
    let clientId = setup.report_client_id;
    const input = (on, step) => {
      // No revoked_at_ms: no authenticated original time.
      if (step.control_record !== undefined) return on.record(ctlRecord(step.control_record), step.revoked_at_ms, step.covered_hosts, now);
      if (step.learn_revoked_at !== undefined) {
        if (step.refused !== undefined) {
          throwsCode(() => on.learnRevokedAt(step.learn_revoked_at, step.revoked_at_ms, now), step.refused);
          return undefined;
        }
        return on.learnRevokedAt(step.learn_revoked_at, step.revoked_at_ms, now);
      }
      if (step.control_ack !== undefined) {
        const link = linkOf(setup.links[step.link]);
        if (step.refused !== undefined) {
          throwsCode(() => on.ack(link, str(step.control_ack), now), step.refused);
          return undefined;
        }
        return on.ack(link, str(step.control_ack), now);
      }
      if (step.tick !== undefined) return on.tick(now);
      throw new Error(`not an input: ${str(step)}`);
    };
    const made = (t, step) => {
      eq(t.made.map((i) => i.reportId), step.made, `${name} made`);
      eq(t.alerts, [], `${name} alerts`);
    };
    const commit = (t) => {
      committed = t.next.toJson();
      ledger = t.next;
    };
    const sendable = (id) => {
      if (!ledger.pendingReports().some((i) => i.reportId === id)) throw new Error(`${id} is not sendable`);
    };
    // A branch is another history from the committed state, kept apart:
    // its steps between a save and a restore of the Station.
    const flat = (steps) => steps.flatMap((s) => ("branch" in s ? [{ branch_start: true }, ...flat(s.branch), { branch_end: true }] : [s]));
    const saved = [];
    for (const step of flat(f.steps)) {
      if ("control_record" in step || "control_ack" in step || "learn_revoked_at" in step || "tick" in step) {
        const t = input(ledger, step);
        if (t === undefined) continue;
        made(t, step);
        if (step.commit !== false) commit(t);
      } else if ("replica" in step) {
        const t1 = input(m.AckLedgerHandle.fromJson(committed), step.replica);
        const t2 = input(m.AckLedgerHandle.fromJson(committed), step.replica);
        eq(t1.next.toJson(), t2.next.toJson(), `${name} replicas' states`);
        eq(t1.made, t2.made, `${name} replicas' intents`);
        made(t1, step.replica);
        commit(t1);
        eq(input(m.AckLedgerHandle.fromJson(committed), step.replica).made, [], `${name} the replica that lost`);
      } else if ("either_order" in step) {
        // Two Stations take the two inputs in either order: the same next
        // state and the same reports; the first commits.
        const both = (x, y) => {
          const t1 = input(m.AckLedgerHandle.fromJson(committed), x);
          const t2 = input(t1.next, y);
          return [t2.next, [...t1.made, ...t2.made].map((i) => i.reportId)];
        };
        const [x, y] = step.either_order;
        const [n1, m1] = both(x, y);
        const [n2, m2] = both(y, x);
        eq(n1.toJson(), n2.toJson(), `${name} either order's states`);
        eq(m1, m2, `${name} either order's reports`);
        eq(m1, step.made, `${name} made`);
        committed = n1.toJson();
        ledger = n1;
      } else if ("branch_start" in step) {
        saved.push([ledger, committed, now, clientId]);
        ledger = m.AckLedgerHandle.fromJson(committed);
      } else if ("branch_end" in step) {
        [ledger, committed, now, clientId] = saved.pop();
      } else if ("expect_start" in step) {
        // Each revocation's start, as the state keeps it.
        const starts = Object.fromEntries(Object.entries(JSON.parse(ledger.toJson()).revocations).map(([p, r]) => [p, r.revoked_at_ms]));
        eq(canon(starts), canon(step.expect_start), `${name} starts`);
      } else if ("advance_ms" in step) {
        now += step.advance_ms;
      } else if ("restart" in step) {
        ledger = m.AckLedgerHandle.fromJson(committed);
        eq(ledger.toJson(), committed, `${name} restart`);
      } else if ("expect_report" in step) {
        eq(canon(ledger.pendingReports().map(intentOut)), canon(step.expect_report), `${name} reports`);
      } else if ("confirm" in step) {
        sendable(step.confirm);
        commit(ledger.confirm(step.confirm));
      } else if ("report_failure" in step) {
        const fl = step.report_failure;
        sendable(fl.report_id);
        const answer = typeof fl.status === "number" ? m.reportAnswer(fl.status) : "retry";
        eq(answer, fl.answer, `${name} answer`);
        const t = answer === "refuse" ? ledger.refuse(fl.report_id) : answer === "stop_reporting" ? ledger.stopReporting(clientId) : undefined;
        eq(canon(t === undefined ? [] : t.alerts.map(alertOut)), canon(fl.alerts ?? []), `${name} alerts`);
        if (t !== undefined) commit(t);
      } else if ("expect_resign_alerts" in step) {
        eq(ledger.resignAlerts(), step.expect_resign_alerts.map((l) => ctlByLabel[l].record.body.record_id).sort(), `${name} resign alerts`);
      } else if ("expect_counts" in step) {
        // The ledger's counts, as its state writes them (`done`).
        eq(canon(JSON.parse(ledger.toJson()).done), canon(step.expect_counts), `${name} counts`);
      } else if ("expect_dropped" in step) {
        eq(ledger.droppedReports(), step.expect_dropped, `${name} dropped`);
      } else if ("expect_refused" in step) {
        eq(ledger.refusedReports(), step.expect_refused, `${name} refused`);
      } else if ("resume_reporting" in step) {
        clientId = step.resume_reporting;
        const t = ledger.resumeReporting(clientId);
        eq(canon(t.alerts.map(alertOut)), canon(step.alerts), `${name} resume alerts`);
        eq(t.made, [], `${name} resume`);
        commit(t);
      } else if ("expect_stopped" in step) {
        eq(ledger.stoppedClientId() ?? false, step.expect_stopped, `${name} stopped`);
        eq(ledger.reportingStopped(), step.expect_stopped !== false, `${name} stopped`);
      } else if (!("expect_portal" in step)) {
        // expect_portal is the Portal's side: no Portal model here.
        throw new Error(`unknown step ${str(step)}`);
      }
    }
  });
}
// The snapshot checker (Astation #114, items 2 and 6): every case of the
// control vectors' `snapshots` through checkControlSnapshotConsistency, and
// its input refused outside its grammar.
const snapshotOut = (a) => {
  if (a.type === "consistent") return { consistent: true };
  const v = { consistent: false, index: a.index, code: a.code, principal: a.principal };
  if (a.recordId !== null) v.record_id = a.recordId;
  if (a.reason !== null) v.reason = a.reason;
  if (a.effect !== null) v.effect = a.effect;
  return v;
};
check("control snapshots: every case through checkControlSnapshotConsistency", () => {
  const run = (c, edit = {}) => {
    const a = {
      origin: c.origin,
      candidate: c.candidate_feed_id,
      retained: c.retained.map(ctlRecord),
      snapshot: c.snapshot.map(ctlRecord),
      marks: Object.entries(c.marks).map(([principal, markMs]) => ({ principal, markMs })),
      covered: c.covered,
      provisioned: c.provisioned,
      ...edit,
    };
    return m.checkControlSnapshotConsistency(logAfter(c.chain), a.origin, a.candidate, a.retained, a.snapshot, a.marks, a.covered, a.provisioned);
  };
  if (ctl.snapshots.length < 8) throw new Error(`${ctl.snapshots.length} snapshot cases`);
  for (const c of ctl.snapshots) same(snapshotOut(run(c)), c.expect, c.label);
  if (!ctl.snapshots.some((c) => c.expect.code === "coverage_dropped")) throw new Error("a coverage_dropped case");
  const n1 = ctl.snapshots.find((c) => c.label === "N1_retained_native_revoke");
  const mark = { principal: "service:svc-discord", markMs: n1.marks["service:svc-discord"] };
  throwsCode(() => run(n1, { snapshot: [ctlRecord("A2_cover"), ctlRecord("P4_unknown_field")] }), "unknown_field");
  throwsCode(() => run(n1, { origin: `${n1.origin}/` }), "malformed");
  throwsCode(() => run(n1, { candidate: n1.candidate_feed_id.toUpperCase() }), "malformed");
  throwsCode(() => run(n1, { marks: [mark, mark] }), "malformed");
  throwsCode(() => run(n1, { marks: [{ principal: "member:dev-mac", markMs: 1 }] }), "malformed");
  throwsCode(() => run(n1, { marks: [{ ...mark, mark_ms: 1 }] }), "malformed");
  throwsCode(() => run(n1, { covered: ["service:svc-discord", "service:svc-discord"] }), "malformed");
  throwsCode(() => run(n1, { provisioned: ["host:host-a"] }), "malformed");
  throwsCode(() => run(n1, { provisioned: ["service:svc-discord", "service:svc-discord"] }), "malformed");
});
// A current manager's re-signed copy of a former manager's stop
// (r9-vectors-resigned-copy; host-work-v1 §11.1, condition (c)): each case
// through checkResignedCopy (the copy, or kind invalid with the copy
// check's code and detail), and the snapshots the effect-only checker
// passes whose stop the copy check refuses.
const rcopy = load("r9-vectors-resigned-copy");
// L, the case's chain (the file's entries), then its freeze carriage.
const rcopyLog = (c) => {
  const now = { wallMs: c.now_ms, monoMs: 1000, bootId: "boot-1" };
  const chain = c.chain.map((label) => str(rcopy.entries.find((e) => e.label === label).entry));
  const log = m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, ...chain], now);
  if (c.freeze !== undefined) log.extend([entry(c.freeze)], now);
  return log;
};
const rcopyRecord = (label) => str(rcopy.records.find((r) => r.label === label).record);
const copyRefusal = (f) => {
  try {
    f();
  } catch (e) {
    eq(e.kind, "invalid", "kind");
    return { code: e.code, ...(e.detail !== "" ? { detail: e.detail } : {}) };
  }
  throw new Error("expected a refusal, nothing thrown");
};
check("resigned copy: every record verifies on its chains as `checks` says", () => {
  let verdicts = 0;
  for (const r of rcopy.records) {
    const json = str(r.record);
    if (r.parse_error !== undefined) {
      throwsCode(() => m.verifyControlRecord(logL(), json), r.parse_error);
      continue;
    }
    for (const c of r.checks) {
      // The file's verdicts name the signer only (no key_seq).
      const { key_seq: _, ...got } = verdictOf(c.chain, m.verifyControlRecord(rcopyLog({ chain: c.chain, now_ms: rcopy.cases[0].now_ms }), json));
      same(got, c, `${r.label} on ${c.chain}`);
      verdicts++;
    }
  }
  if (verdicts < 84) throw new Error(`${verdicts} verdicts`);
});
check("resigned copy: every case through checkResignedCopy", () => {
  same(m.resignedCopyCodes(), rcopy.codes, "codes");
  const codes = new Set();
  for (const c of rcopy.cases) {
    const judge = () => m.checkResignedCopy(rcopyLog(c), c.original_json, c.copy_json, c.candidate_feed_id);
    if (c.expect === undefined) {
      const got = copyRefusal(judge);
      same(got, { code: c.code, ...(c.detail !== undefined ? { detail: c.detail } : {}) }, c.label);
      codes.add(got.code);
      continue;
    }
    const v = judge();
    const out = { original_record_id: v.originalRecordId, copy_record_id: v.copyRecordId, signer: v.signer, principal: v.principal, action: v.action, feed: v.feed };
    same(out, c.expect, c.label);
  }
  same([...codes].sort(), [...rcopy.codes].sort(), "every code");
});
check("resigned copy: the snapshot checker passes what the copy check refuses", () => {
  for (const p of rcopy.checker_passes) {
    const snap = p.snapshot;
    const marks = Object.entries(snap.marks).map(([principal, markMs]) => ({ principal, markMs }));
    const a = m.checkControlSnapshotConsistency(rcopyLog(p), snap.origin, snap.candidate_feed_id, snap.retained.map(rcopyRecord), snap.snapshot.map(rcopyRecord), marks, snap.covered, snap.provisioned);
    same(snapshotOut(a), snap.expect, `${p.label}: consistent`);
    const got = copyRefusal(() => m.checkResignedCopy(rcopyLog(p), rcopyRecord(p.original), rcopyRecord(p.copy), p.candidate_feed_id));
    same(got, { code: p.code, detail: p.detail }, `${p.label}: refused as a copy`);
  }
});
check("Station acks: a call never changes its handle; the state loads only as written", () => {
  const f = load("r9-control-ack-per-effect");
  const st = f.setup.station;
  const linkB = linkOf(f.setup.links["host-b"]);
  const nowMs = 1793620940000;
  const l = new m.AckLedgerHandle(st.origin, st.account_id, st.genesis_hash).record(ctlRecord("S4_revoke"), 1793620903000, ["host-b", "host-c"], nowMs).next;
  const before = l.toJson();
  const ack = str(f.steps[6].control_ack);
  const t1 = l.ack(linkB, ack, nowMs);
  const t2 = l.ack(linkB, ack, nowMs);
  // The commit failed: the handle is as it was, and the same call again gives the same.
  eq(l.toJson(), before);
  eq(t1.next.toJson(), t2.next.toJson());
  eq(t1.made, t2.made);
  eq(t1.made.length, 1);
  const id = t1.made[0].reportId;
  eq(t1.next.refuse(id).alerts, [{ type: "report_refused", reportId: id }]);
  eq(t1.next.pendingReports().length, 1);
  const stopped = t1.next.stopReporting("station-1").next;
  eq([stopped.reportingStopped(), stopped.stoppedClientId(), stopped.pendingReports()], [true, "station-1", []]);
  eq(t1.next.reportingStopped(), false);
  // The same report client ID keeps every report; another drops them.
  eq(stopped.resumeReporting("station-1").next.pendingReports(), t1.next.pendingReports());
  const other = stopped.resumeReporting("station-2");
  eq(other.alerts, [{ type: "reports_dropped", clientId: "station-1", dropped: [id] }]);
  eq([other.next.droppedReports(), other.next.droppedClientIds()], [[id], ["station-1"]]);
  throwsCode(() => l.stopReporting("a b"), "malformed");
  const text = t1.next.toJson();
  eq(m.AckLedgerHandle.fromJson(text).toJson(), text);
  throwsCode(() => m.AckLedgerHandle.fromJson("["), "malformed");
  throwsCode(() => m.AckLedgerHandle.fromJson(text.replace('"v":1', '"v":2')), "unsupported_version");
  throwsCode(() => m.AckLedgerHandle.fromJson(text.replace("{", '{"extra":1,')), "stored_invalid");
  throwsCode(() => new m.AckLedgerHandle("https://Station-dev.agora.build/", st.account_id, st.genesis_hash), "malformed");
  throwsCode(() => l.ack({ ...linkB, connectionId: "" }, ack, nowMs), "incomplete_link");
  throwsCode(() => l.ack({ ...linkB, hostID: "host-b" }, ack, nowMs), "malformed");
  throwsCode(() => l.ack(linkB, ack.replaceAll("host-b", "host-c"), nowMs), "not_the_link");
  throwsCode(() => l.record(ctlRecord("P4_unknown_field"), 0, [], nowMs), "unknown_field");
  throwsCode(() => l.learnRevokedAt("service:svc-discord", 2 ** 53, nowMs), "malformed");
  throwsCode(() => l.learnRevokedAt("service:svc-other", 0, nowMs), "unknown_revocation");
});
check("Station calls: fixture acks read and write back; pages, heads and fetches round-trip; builders refuse what readers refuse", () => {
  for (const name of ACKS) {
    for (const step of load(name).steps) {
      const msg = (step.replica ?? step).control_ack;
      if (msg === undefined) continue;
      const read = m.relayDecodeToStation(str(msg));
      eq(read.type, "control_ack");
      eq(m.canonicalJson(m.relayControlAck(read.ack)), canon(msg), name);
    }
  }
  const { origin, feed_id: feed } = ctl.stations.A;
  // Correlation: the call's id is the caller's, a lowercase UUID v4.
  const request = "5d0e9a3c-2b1f-4c8d-9e7a-6b5c4d3e2f10";
  const sync = m.relayDecodeToStation(m.relayControlSync(request, origin, feed, 7));
  eq([sync.type, sync.requestId, sync.origin, sync.feedId, sync.after], ["control_sync", request, origin, feed, 7]);
  const first = m.relayDecodeToStation(m.relayControlSync(request, origin, undefined, 0));
  eq([first.type, first.feedId ?? null, first.after], ["control_sync", null, 0]);
  throwsCode(() => m.relayControlSync(request, origin, undefined, 5), "malformed");
  throwsCode(() => m.relayControlSync(request.toUpperCase(), origin, feed, 7), "malformed");
  const page = ["S1_cover", "S4_revoke", "M1_revoke"].map((label, i) => ({ feedSeq: i + 1, recordJson: ctlRecord(label) }));
  const result = (after, head, records) => m.relayControlSyncResult(request, origin, feed, after, head, 1793620940000, records);
  const built = result(0, 3, page);
  const read = m.relayDecodeToHost(built);
  eq([read.type, read.requestId, read.after], ["control_sync_result", request, 0]);
  eq(read.records.map((r) => m.canonicalJson(r.recordJson)), page.map((r) => m.canonicalJson(r.recordJson)));
  eq(m.relayControlSyncAnswers(m.relayControlSync(request, origin, feed, 0), built), "answers");
  eq(m.relayControlSyncAnswers(m.relayControlSync(request, origin, feed, 1), built), "after");
  const refusedPage = page.map((r, i) => (i === 1 ? { ...r, recordJson: ctlRecord("P4_unknown_field") } : r));
  throwsCode(() => result(0, 3, refusedPage), "unknown_field");
  throwsCode(() => result(0, 2, page), "malformed");
  throwsCode(() => result(0, 3, [page[1], page[0]]), "malformed");
  // Strictly after the echoed after; a head below after holds no record.
  throwsCode(() => result(1, 3, page), "malformed");
  eq(m.relayDecodeToHost(result(9, 3, [])).records.length, 0);
  throwsCode(() => result(9, 3, [page[2]]), "malformed");
  const membership = { seq: mlog.head.seq, hash: mlog.head.hash };
  const feeds = [{ origin, feedId: feed, head: 3, stationTime: 1793620940000 }];
  const hm = m.relayHeads(feeds, membership);
  const heads = m.relayDecodeToHost(hm);
  eq([heads.type, heads.feeds, heads.membership], ["heads", feeds, membership]);
  throwsCode(() => m.relayDecodeToHost(str({ ...JSON.parse(hm), mailbox: { mailbox_id: feed, head: 1 } })), "unknown_field");
  const fetch = m.relayDecodeToStation(m.relayMembershipFetch(2));
  eq([fetch.type, fetch.after], ["membership_fetch", 2]);
  const entries = ["E3", "E4", "E5", "E6"].map(entry);
  const fetched = m.relayDecodeToHost(m.relayMembershipFetchResult(membership, entries));
  eq([fetched.type, fetched.head], ["membership_fetch_result", membership]);
  eq(fetched.entries.map((e) => m.canonicalJson(e)), entries.map((e) => m.canonicalJson(e)));
  throwsCode(() => m.relayDecodeToHost(m.relayControlSync(request, origin, undefined, 0)), "wrong_message");
  throwsCode(() => m.relayDecodeToStation(str({ type: "relay", op: "push_hint", hints: [] })), "wrong_message");
  throwsCode(() => m.relayDecodeToStation("{"), "not_strict");
});
// designs/protocol/fixtures/r9-vectors-host-route.json's `removed` section
// (designs/groups.md §10): a route proof checked as a removed host's.
check("host route: a removed host's proof names its host, the trust generation of its key and the entry that removed it (groups.md §10)", () => {
  const route = load("r9-vectors-host-route");
  const own = Object.fromEntries(route.entries.map((e) => [e.label, str(e.entry)]));
  const logOf = (chain) => m.MembershipLog.verify(ACCOUNT, GENESIS, [...L, ...chain.map((label) => own[label])], NOW);
  const nonce = unhex(route.challenge.nonce_hex);
  const { room, atem_id: atemId } = route.challenge;
  const run = (c) => m.verifyRemovedHostRoute(logOf(c.chain), str(c.message.proof), nonce, room, atemId);
  const { valid, invalid } = route.removed;
  eq(valid.length, 4, "valid cases");
  for (const c of valid) {
    eq(run(c), { hostId: c.expect.host_id, hostTrustGen: c.expect.host_trust_gen, removedAtSeq: c.expect.removed_at_seq }, c.label);
  }
  eq(invalid.length, 16, "invalid cases");
  for (const c of invalid) {
    const e = throwsCode(() => run(c), c.code);
    eq([e.kind, e.code], ["invalid", c.code], c.label);
  }
  throwsCode(() => m.verifyRemovedHostRoute(logOf(valid[0].chain), str(valid[0].message.proof), nonce.slice(0, 31), room, atemId), "malformed");
});
check("Station calls: the three refusals exactly and read strictly; a stale-association ack refused without disclosure or ledger advance", () => {
  const refusals = [
    [m.relayControlSyncRefused, "control_sync_refused"],
    [m.relayMembershipFetchRefused, "membership_fetch_refused"],
    [m.relayControlAckRefused, "control_ack_refused"],
  ];
  for (const [build, op] of refusals) {
    const msg = build("forbidden");
    eq(canon(JSON.parse(msg)), canon({ type: "relay", op, code: "forbidden" }), op);
    eq(m.relayDecodeToHost(msg), { type: op, code: "forbidden" }, op);
    throwsCode(() => m.relayDecodeToStation(msg), "wrong_message");
    throwsCode(() => build("not_found"), "malformed");
    const bad = [
      ['"code":"not_found"', "malformed"],
      ['"code":null', "malformed"],
      ['"code":"forbidden","feed_id":"x"', "unknown_field"],
      ['"code":"forbidden","code":"forbidden"', "not_strict"],
    ];
    for (const [fields, code] of bad) throwsCode(() => m.relayDecodeToHost(`{"type":"relay","op":"${op}",${fields}}`), code);
  }
  // A stale association: the link was verified at trust generation 2, the ack claims 1.
  const f = load("r9-control-ack-deadline");
  const st = f.setup.station;
  const nowMs = 1793620940000;
  const l = new m.AckLedgerHandle(st.origin, st.account_id, st.genesis_hash).record(ctlRecord("S4_revoke"), 1793620903000, ["host-b"], nowMs).next;
  const before = l.toJson();
  const ack = str(f.steps[1].control_ack);
  const link = { ...linkOf(f.setup.links["host-b"]), hostTrustGen: 2 };
  throwsCode(() => l.ack(link, ack, nowMs), "not_the_link");
  eq(l.toJson(), before);
  eq(l.pendingReports(), []);
  const reply = m.relayControlAckRefused("forbidden");
  for (const secret of [st.account_id, st.genesis_hash, st.origin, "host-b", ctlByLabel.S4_revoke.record.body.record_id]) {
    if (reply.includes(secret)) throw new Error(`the refusal names ${secret}`);
  }
  eq(l.ack({ ...link, hostTrustGen: 1 }, ack, nowMs).made.length, 2);
});
// r9-vectors-station-calls (host-work-v1 §11.4): every message of the six
// Station calls and the three refusals as the builders write it, byte for
// byte from its fields (an ack is written again from what it decoded to), read
// back to those fields (each page record judged by parseControlRecord as the
// file says), refused by the other side's reader, and every invalid text
// refused with its code. A page record the control parser refuses can't be
// built: a Station serves only what it validated at intake.
const calls = load("r9-vectors-station-calls");
check("Station calls: the byte goldens build exactly, read back to their fields and are refused by the other side; every invalid variant is refused with its code", () => {
  const camel = (feed) => ({ origin: feed.origin, feedId: feed.feed_id, head: feed.head, stationTime: feed.station_time });
  const judge = (recordJson) => {
    try {
      return { parses: true, record_id: m.parseControlRecord(recordJson).recordId };
    } catch (e) {
      return { parses: false, error: e.code };
    }
  };
  eq(calls.max_message_bytes, 262144);
  eq(calls.calls.length >= 20, true, "goldens");
  // The shared vocabulary of reasons (O5), exported: a reason outside it is
  // a later version's, unrecognized.
  const vocabulary = m.controlWhyCodes();
  same(vocabulary, calls.why_codes, "the vocabulary of reasons");
  const reasonsOf = (name) =>
    calls.calls
      .find((c) => c.name === name)
      .fields.results.flatMap((r) => r.effects)
      .flatMap((e) => (e.why === undefined ? [] : [e.why]));
  eq(reasonsOf("control_ack_with_reasons").every((w) => vocabulary.includes(w)), true, "known reasons");
  eq(reasonsOf("control_ack_with_unrecognized_reasons").filter((w) => !vocabulary.includes(w)).length, 2, "unrecognized reasons");
  for (const c of calls.calls) {
    const f = c.fields;
    const wire = c.wire;
    const name = c.name;
    const decode = c.direction === "to_host" ? m.relayDecodeToHost : m.relayDecodeToStation;
    const other = c.direction === "to_host" ? m.relayDecodeToStation : m.relayDecodeToHost;
    throwsCode(() => other(wire), "wrong_message");
    const read = decode(wire);
    eq(read.type, c.op, `${name} type`);
    switch (c.op) {
      case "control_sync":
        eq(m.relayControlSync(f.request_id, f.origin, f.feed_id, f.after), wire, name);
        eq([read.requestId, read.origin, read.feedId ?? null, read.after], [f.request_id, f.origin, f.feed_id ?? null, f.after], name);
        break;
      case "control_sync_result": {
        const records = f.records.map((r) => ({ feedSeq: r.feed_seq, recordJson: str(r.record) }));
        const refused = c.judged.find((j) => !j.parses);
        eq(refused !== undefined, c.hand_assembled === true, `${name} hand_assembled`);
        const build = () => m.relayControlSyncResult(f.request_id, f.origin, f.feed_id, f.after, f.head, f.station_time, records);
        if (refused === undefined) eq(build(), wire, name);
        else throwsCode(build, refused.error);
        eq(
          [read.requestId, read.origin, read.feedId, read.after, read.head, read.stationTime],
          [f.request_id, f.origin, f.feed_id, f.after, f.head, f.station_time],
          name,
        );
        eq(read.records.length, f.records.length, `${name} records`);
        read.records.forEach((r, i) => {
          eq(r.feedSeq, f.records[i].feed_seq, `${name} feed_seq`);
          same(JSON.parse(r.recordJson), f.records[i].record, `${name} record ${i}`);
          const { feed_seq: _seq, ...want } = c.judged[i];
          eq(c.judged[i].feed_seq, r.feedSeq, `${name} judged`);
          same(judge(r.recordJson), want, `${name} record ${i} judged`);
        });
        break;
      }
      case "heads":
        eq(m.relayHeads(f.feeds.map(camel), head(f.membership)), wire, name);
        same(read.feeds, f.feeds.map(camel), `${name} feeds`);
        same(read.membership, f.membership, `${name} membership`);
        break;
      case "control_ack":
        eq(m.relayControlAck(read.ack), wire, `${name} written again`);
        // What it decoded to, field by field, against the golden's fields (a
        // mapping wrong both ways round wouldn't show in the re-encoding).
        same(
          {
            account_id: read.ack.accountId,
            cursor: read.ack.cursor,
            feed_id: read.ack.feedId,
            genesis_hash: read.ack.genesisHash,
            host_id: read.ack.hostId,
            host_trust_gen: read.ack.hostTrustGen,
            origin: read.ack.origin,
            results: read.ack.results.map((r) => ({ effects: r.effects.map(effectOut), record_id: r.recordId })),
          },
          f,
          `${name} decoded`,
        );
        break;
      case "membership_fetch":
        eq(m.relayMembershipFetch(f.after), wire, name);
        eq(read.after, f.after, name);
        break;
      case "membership_fetch_result":
        eq(m.relayMembershipFetchResult(head(f.head), f.entries.map(str)), wire, name);
        same(read.head, f.head, `${name} head`);
        same(read.entries.map((e) => JSON.parse(e)), f.entries, `${name} entries`);
        break;
      default: {
        const refuse = { control_sync_refused: m.relayControlSyncRefused, membership_fetch_refused: m.relayMembershipFetchRefused, control_ack_refused: m.relayControlAckRefused }[c.op];
        eq(refuse(f.code), wire, name);
        eq(read, { type: c.op, code: f.code }, name);
      }
    }
  }
  const textOf = (c) => c.wire ?? c.wire_fill.prefix + c.wire_fill.fill.repeat(c.wire_fill.count) + c.wire_fill.suffix;
  // Exactly the bound is read, the same bound for every call that can carry a
  // large page; `accepts` is what it gives back.
  for (const c of calls.at_the_bound) {
    const wire = textOf(c);
    eq(Buffer.byteLength(wire), 262144, `${c.name} bytes`);
    const read = m.relayDecodeToHost(wire);
    eq(read.type, c.op, c.name);
    same(read.head, c.accepts.head, `${c.name} head`);
    if (c.op === "control_sync_result") {
      eq(read.head, c.accepts.head, `${c.name} head`);
      eq(read.records.length, c.accepts.records, `${c.name} records`);
      eq(read.records.map((r) => judge(r.recordJson).parses), c.accepts.records_parse, `${c.name} parse`);
    } else {
      eq(read.entries.length, c.accepts.entries, `${c.name} entries`);
    }
    throwsCode(() => m.relayDecodeToStation(wire), "wrong_message");
  }
  for (const bad of calls.invalid) {
    throwsCode(() => (bad.reader === "to_host" ? m.relayDecodeToHost : m.relayDecodeToStation)(textOf(bad)), bad.code);
  }
});
check("Station calls: correlation, each matching case's verdict through relayControlSyncAnswers", () => {
  const seen = new Set();
  eq(calls.matching.length >= 9, true, "matching cases");
  for (const c of calls.matching) {
    eq(c.calls.length, c.verdicts.length, `${c.name} verdicts`);
    c.calls.forEach((call, i) => {
      const got = m.relayControlSyncAnswers(call, c.result);
      eq(got, c.verdicts[i], `${c.name} call ${i}`);
      seen.add(got);
    });
  }
  same([...seen].sort(), ["after", "answers", "feed_id", "origin", "request_id"], "every verdict");
  const [first] = calls.matching;
  throwsCode(() => m.relayControlSyncAnswers(first.result, first.result), "wrong_message");
  throwsCode(() => m.relayControlSyncAnswers(first.calls[0], first.calls[0]), "wrong_message");
  throwsCode(() => m.relayControlSyncAnswers(first.calls[0], m.relayControlSyncRefused("forbidden")), "wrong_message");
});
check("Station: the Portal's statuses in their classes", () => {
  const want = { 200: "confirm", 401: "retry", 408: "retry", 429: "retry", 500: "retry", 503: "retry", 400: "refuse", 404: "refuse", 409: "refuse", 413: "refuse", 415: "refuse", 204: "refuse", 302: "refuse", 403: "stop_reporting" };
  for (const [status, answer] of Object.entries(want)) eq(m.reportAnswer(Number(status)), answer, status);
  throwsCode(() => m.reportAnswer(200.5), "malformed");
});

// ------------------------------- delegated host work: envelopes and results
// r9-vectors-host-envelope (host-work-v1 §11.5; planned, host role, feature
// `host`): the device lists (log L and the file's `entries`), the builders
// reproducing every `built` object byte for byte, and every check's verdict
// through openEnvelope or acceptResult, with the plaintext an open gives.
const mail = load("r9-vectors-host-envelope");
const mailEntry = Object.fromEntries(mail.entries.map((e) => [e.label, e]));
const mailObject = Object.fromEntries(mail.objects.map((o) => [o.label, o]));
const mailList = (chain) => {
  const log = logL();
  eq(log.extend(chain.map((label) => str(mailEntry[label].entry)), NOW).stop, null, `chain ${chain}`);
  return log;
};
// Every host key under its r9-vectors-keys name, and every host encryption key.
const mailStore = () => {
  const store = new m.SoftwareKeyStore();
  for (const [name, k] of Object.entries(keys)) {
    if (k.host_key) store.insertEd25519(name, unhex(k.host_key.secret_hex));
    if (name.startsWith("host-") && k.enc) store.insertX25519(name, unhex(k.enc.secret_hex));
  }
  return store;
};
const encRaw = (name) => unhex(keys[name].enc.pub_hex);
const mailHost = (h) => ({ hostId: h.host_id, hostTrustGen: h.host_trust_gen });
const mailFields = (b) => ({
  accountId: b.account_id,
  genesisHash: b.genesis_hash,
  sender: mailHost(b.sender),
  recipient: mailHost(b.recipient),
  encKid: b.recipient.enc_kid,
  id: b.id,
  createdAt: b.created_at,
  expiresAt: b.expires_at,
  signedAtHead: { seq: b.signed_at_head.seq, hash: b.signed_at_head.hash },
  // An envelope's item; a result has none.
  ...(b.kind === undefined ? {} : { item: { kind: b.kind, groupId: b.group_id } }),
});
// The keys it accepts, and every key it made (`generated`), by their key ids.
const mailRecipient = (r) => ({
  ...mailHost(r),
  keys: r.keys.map((name) => ({ keyId: name, encKid: m.encKid(encRaw(name)) })),
  generated: r.generated.map((name) => m.encKid(encRaw(name))),
});
const mailOutbox = (o) => ({ recipient: mailHost(o.recipient), itemId: o.item_id });
// A verdict as `expect` writes it; an open's plaintext against the object's.
const mailExpect = (c, got) => {
  const { type, plainJson, hostId, hostTrustGen, objectId, senderHost, ...rest } = got;
  const v = { verdict: type, ...rest };
  if (hostId !== undefined) Object.assign(v, { host_id: hostId, host_trust_gen: hostTrustGen });
  if (objectId !== undefined) v.object_id = objectId;
  // An authenticated refusal's sender host is a record: {hostId, hostTrustGen}.
  if (senderHost !== undefined) v.sender = { host_id: senderHost.hostId, host_trust_gen: senderHost.hostTrustGen };
  same(v, c.expect, c.label);
  const sealed = mailObject[c.object].sealed;
  if (plainJson === undefined) return;
  if (sealed.plaintext !== undefined) eq(plainJson, sealed.plaintext, c.label);
  else eq([Buffer.byteLength(plainJson), createHash("sha256").update(plainJson).digest("hex")], [sealed.plaintext_bytes, sealed.plaintext_sha256], c.label);
};
check("host mail: the entries extend log L to their hashes", () => {
  for (const e of mail.entries) {
    const r = mailList(e.chain).extend([str(e.entry)], NOW);
    eq(r.stop, null, e.label);
    eq(r.head.hash, e.entry_hash, e.label);
  }
});
check("host mail: the builders reproduce every built object; a fresh seal opens; what no builder seals is refused", () => {
  const store = mailStore();
  let built = 0;
  for (const o of mail.objects.filter((x) => x.built && x.sealed.plaintext !== undefined)) {
    const seal = o.kind === "envelope" ? m.sealEnvelopeWithIkm : m.sealResultWithIkm;
    eq(seal(store, o.signed_with, mailFields(o.object.body), o.sealed.plaintext, encRaw(o.sealed.to), unhex(o.sealed.ikmE_hex)), m.canonicalJson(str(o.object)), o.label);
    built++;
  }
  if (built < 20) throw new Error(`${built} built`);
  const B = ["M7_add_host_b", "M8_enc_a", "M9_enc_b", "M10_add_host_evil", "M11_group"];
  const toB = mailRecipient({ host_id: "host-b", host_trust_gen: 1, keys: ["host-b-enc-1"], generated: ["host-b-enc-1"] });
  const req = mailObject.request;
  const fresh = m.sealEnvelope(store, "host-a", mailFields(req.object.body), req.sealed.plaintext, encRaw("host-b-enc-1"));
  eq(m.openEnvelope(fresh, mailList(B), toB, store, mail.now), { type: "open", plainJson: req.sealed.plaintext, sender: "host:host-a" });
  // The builder seals a plaintext's canonical form only.
  const loose = mailObject.plaintext_not_canonical;
  const canonical = m.sealEnvelope(store, "host-a", mailFields(loose.object.body), loose.sealed.plaintext, encRaw("host-b-enc-1"));
  eq(m.openEnvelope(canonical, mailList(B), toB, store, mail.now).plainJson, m.canonicalJson(loose.sealed.plaintext));
  const receipt = mailObject.delivered;
  const freshResult = m.sealResult(store, "host-b", mailFields(receipt.object.body), receipt.sealed.plaintext, encRaw("host-a-enc-1"));
  const toA = mailRecipient({ host_id: "host-a", host_trust_gen: 1, keys: ["host-a-enc-1"], generated: ["host-a-enc-1"] });
  const row = mailOutbox(mail.checks.find((c) => c.label === "delivered_accepted").outbox);
  eq(m.acceptResult(freshResult, mailList(B), toA, row, store, mail.now).type, "accepted");
  throwsCode(() => m.sealEnvelope(store, "host-a", mailFields(mailObject.plaintext_null.object.body), mailObject.plaintext_null.sealed.plaintext, encRaw("host-b-enc-1")), "null_value");
  throwsCode(() => m.sealResult(store, "host-b", mailFields(mailObject.receipt_dropped_answer.object.body), mailObject.receipt_dropped_answer.sealed.plaintext, encRaw("host-a-enc-1")), "malformed");
  // The enc_kid names the key sealed to.
  throwsCode(() => m.sealEnvelope(store, "host-a", mailFields(req.object.body), req.sealed.plaintext, encRaw("host-a-enc-1")), "malformed");
});
check("host mail: every envelope check's verdict (openEnvelope)", () => {
  const store = mailStore();
  let n = 0;
  for (const c of mail.checks.filter((x) => x.call === "open_envelope")) {
    mailExpect(c, m.openEnvelope(str(mailObject[c.object].object), mailList(c.chain), mailRecipient(c.receiver), store, c.now));
    n++;
  }
  if (n < 60) throw new Error(`${n} checks`);
});
check("host mail: every result check's verdict (acceptResult)", () => {
  const store = mailStore();
  let n = 0;
  for (const c of mail.checks.filter((x) => x.call === "accept_result")) {
    mailExpect(c, m.acceptResult(str(mailObject[c.object].object), mailList(c.chain), mailRecipient(c.receiver), mailOutbox(c.outbox), store, c.now));
    n++;
  }
  if (n < 20) throw new Error(`${n} checks`);
});

// ------------------------------------------------- a phone's native mail
// r9-vectors-native-envelope (designs/offline-tasks.md §1, §7.3): the
// entries extend log L, sealNativeEnvelopeWithIkm reproduces every built
// object byte for byte (a task's pad included), every check's verdict
// through openNativeEnvelope (host role) or a host's reader, openEnvelope,
// the standings and recipients, and the phone's builders: the recipient,
// pin and head from its own list, the id minted, a task over 4 KiB, signed
// under NativeMail (routine), opened by the host as composed.
const nat = load("r9-vectors-native-envelope");
const natEntry = Object.fromEntries(nat.entries.map((e) => [e.label, e]));
const natObject = Object.fromEntries(nat.objects.map((o) => [o.label, o]));
const NAT_NOW = { wallMs: nat.now, monoMs: 1000, bootId: "boot-1" };
const NAT_WAIT = 24 * 3600 * 1000 + 1;
const NAT_B = ["N7_add_host_b", "N8_enc_b", "N9_add_desk"];
const natList = (chain, waitEnded = false) => {
  const log = m.MembershipLog.verify(ACCOUNT, GENESIS, L, NAT_NOW);
  eq(log.extend(chain.map((label) => str(natEntry[label].entry)), NAT_NOW).stop, null, `chain ${chain}`);
  if (waitEnded) log.advance({ wallMs: nat.now + NAT_WAIT, monoMs: 1000 + NAT_WAIT, bootId: "boot-1" });
  return log;
};
// Every device key under <name>/auth, every host key and host encryption key
// under its name.
const natStore = () => {
  const store = mailStore();
  for (const [name, k] of Object.entries(keys)) {
    if (k.auth?.alg === "p256") store.insertP256(`${name}/auth`, unhex(k.auth.secret_hex));
    if (k.auth?.alg === "ed25519") store.insertEd25519(`${name}/auth`, unhex(k.auth.secret_hex));
  }
  return store;
};
// What a receiver reads: a task's pad dropped.
const unpadded = (text) => {
  const v = JSON.parse(text);
  if (v.kind === "task") delete v.pad;
  return m.canonicalJson(str(v));
};
const natVerdict = (got) => {
  const { type, plainJson, deviceId, objectId, closed, ...rest } = got;
  const v = { verdict: type, ...rest };
  if (deviceId !== undefined) v.device_id = deviceId;
  if (objectId !== undefined) v.object_id = objectId;
  if (closed) v.closed = { task_id: closed.taskId, workflow_id: closed.workflowId, expires_at: closed.expiresAt };
  return [v, plainJson];
};
const natMail = (label) => {
  const b = natObject[label].object.body;
  return { deviceId: b.sender.device_id, hostId: b.recipient.host_id, createdAt: b.created_at, expiresAt: b.expires_at };
};
const natStop = (text) => {
  const v = JSON.parse(text);
  if (v.kind === "cancel") return { type: "cancel", taskId: v.task_id };
  return v.rollback ? { type: "interrupt", taskId: v.task_id, rollbackTaskId: v.rollback.task_id } : { type: "interrupt", taskId: v.task_id };
};
const toHostB = () => mailRecipient({ host_id: "host-b", host_trust_gen: 1, keys: ["host-b-enc-1"], generated: ["host-b-enc-1"] });
check("native mail: the entries extend log L to their hashes", () => {
  for (const e of nat.entries) {
    const r = natList(e.chain).extend([str(e.entry)], NAT_NOW);
    eq(r.stop, null, e.label);
    eq(r.head.hash, e.entry_hash, e.label);
  }
});
check("native mail: the builder reproduces every built object (a task's pad included)", () => {
  const store = natStore();
  let built = 0;
  for (const o of nat.objects.filter((x) => x.kind === "native" && x.built && x.sealed.plaintext !== undefined)) {
    const b = o.object.body;
    const fields = {
      accountId: b.account_id,
      genesisHash: b.genesis_hash,
      deviceId: b.sender.device_id,
      recipient: { hostId: b.recipient.host_id, hostTrustGen: b.recipient.host_trust_gen },
      encKid: b.recipient.enc_kid,
      id: b.id,
      createdAt: b.created_at,
      expiresAt: b.expires_at,
      signedAtHead: { seq: b.signed_at_head.seq, hash: b.signed_at_head.hash },
    };
    eq(m.sealNativeEnvelopeWithIkm(store, o.signed_with, fields, o.sealed.plaintext, encRaw(o.sealed.to), unhex(o.sealed.ikmE_hex)), m.canonicalJson(str(o.object)), o.label);
    built++;
  }
  if (built < 10) throw new Error(`${built} built`);
});
check("native mail: every check's verdict (openNativeEnvelope; a host's reader, openEnvelope)", () => {
  const store = natStore();
  let n = 0;
  for (const c of nat.checks) {
    const object = str(natObject[c.object].object);
    const log = natList(c.chain, c.wait_ended === true);
    if (c.call === "open_native_envelope") {
      const [v, plain] = natVerdict(m.openNativeEnvelope(object, log, mailRecipient(c.receiver), store, c.now));
      same(v, c.expect, c.label);
      const sealed = natObject[c.object].sealed;
      if (plain !== undefined) {
        if (sealed.plaintext !== undefined) eq(plain, unpadded(sealed.plaintext), c.label);
        else eq([Buffer.byteLength(plain), createHash("sha256").update(plain).digest("hex")], [sealed.plaintext_bytes, sealed.plaintext_sha256], c.label);
      }
    } else {
      const { type, ...rest } = m.openEnvelope(object, log, mailRecipient(c.receiver), store, c.now);
      same({ verdict: type, ...rest }, c.expect, c.label);
    }
    n++;
  }
  if (n < 70) throw new Error(`${n} checks`);
});
check("native mail: standings and recipients (nativeMailStanding, nativeMailRecipient)", () => {
  for (const c of nat.standings) eq(m.nativeMailStanding(natList(c.chain, c.wait_ended === true), c.device_id, c.signed_seq) ?? "holds", c.expect, c.label);
  for (const c of nat.recipients) {
    const got = m.nativeMailRecipient(natList(c.chain), c.host_id);
    if (got.type === "recipient") {
      eq(got.encKid, m.encKid(encRaw(c.expect.key)), c.label);
      same({ host_id: got.host.hostId, host_trust_gen: got.host.hostTrustGen, enc_kid: got.encKid, key: c.expect.key }, c.expect, c.label);
    } else same({ reason: got.reason }, c.expect, c.label);
  }
});
check("native mail: the phone's builders seal what the host opens; what no host takes is refused", () => {
  const store = natStore();
  const b = () => natList(NAT_B);
  const opened = (object) => m.openNativeEnvelope(object.objectJson, b(), toHostB(), store, nat.now);
  const body = (object) => JSON.parse(object.objectJson).body;
  const sameBody = (object, label) => {
    const got = body(object);
    const want = { ...natObject[label].object.body };
    eq(got.id, object.id, label);
    if (got.id === want.id) throw new Error(`${label}: the id is minted`);
    for (const v of [got, want]) {
      delete v.id;
      delete v.sealed_hash;
    }
    same(got, want, label);
  };
  const t = JSON.parse(natObject.task.sealed.plaintext);
  const task = m.nativeMailSealTask(store, "dev-phone/auth", b(), natMail("task"), str(t.task));
  sameBody(task, "task");
  if (Buffer.byteLength(task.objectJson) <= 4096) throw new Error("a task over 4 KiB");
  eq(opened(task), { type: "open", plainJson: unpadded(natObject.task.sealed.plaintext), sender: "member:dev-phone" });
  for (const label of ["cancel", "interrupt", "interrupt_rollback"]) {
    const text = natObject[label].sealed.plaintext;
    const stop = m.nativeMailSealStop(store, "dev-phone/auth", b(), natMail(label), natStop(text));
    sameBody(stop, label);
    if (Buffer.byteLength(stop.objectJson) > 4096) throw new Error(`${label}: a stop at most 4 KiB`);
    eq(opened(stop), { type: "open", plainJson: text, sender: "member:dev-phone" }, label);
  }
  // Ed25519 (dev-desk).
  const d = JSON.parse(natObject.task_desk.sealed.plaintext);
  const desk = m.nativeMailSealTask(store, "dev-desk/auth", b(), natMail("task_desk"), str(d.task));
  eq(opened(desk).sender, "member:dev-desk");
  // Refused before anything is signed, naming why.
  const cancel = natStop(natObject.cancel.sealed.plaintext);
  const refused = (mail, key, why) => {
    try {
      m.nativeMailSealStop(store, key, b(), mail, cancel);
    } catch (e) {
      eq(e.code, "malformed", why);
      if (!String(e.detail).endsWith(why)) throw new Error(`${why}: ${e.detail}`);
      return;
    }
    throw new Error(`${why}: sealed`);
  };
  refused({ ...natMail("cancel"), hostId: "host-z" }, "dev-phone/auth", "unknown_host");
  refused({ ...natMail("cancel"), hostId: "host-a" }, "dev-phone/auth", "no_host_enc_key");
  refused({ ...natMail("cancel"), deviceId: "dev-ipad" }, "dev-ipad/auth", "removed_sender");
  refused({ ...natMail("cancel"), deviceId: "svc-discord" }, "svc-discord/auth", "not_a_native");
  refused(natMail("cancel"), "dev-desk/auth", "auth_key_mismatch");
  refused({ ...natMail("cancel"), expiresAt: natMail("cancel").createdAt }, "dev-phone/auth", "times");
  throwsCode(() => m.nativeMailSealStop(store, "dev-phone/auth", b(), natMail("cancel"), { type: "interrupt", taskId: cancel.taskId, rollbackTaskId: cancel.taskId }), "malformed");
  throwsCode(() => m.nativeMailSealStop(store, "dev-phone/auth", b(), { ...natMail("cancel"), id: "x" }, cancel), "malformed");
});

// r9-vectors-mailbox-calls' natives' parts: heads with the native mailbox,
// natives' objects' hash, and every native's put of the scenarios read as
// one (relayMailboxDecodeToStation) and answered (relayMailboxAnswers); a
// phone's put frame (relayMailboxPut). Its put_checks are the Station's
// native_put_check, in the crate the Station links, not the bindings.
const mcalls = load("r9-vectors-mailbox-calls");
const fill = (c) => (c.wire_fill ? c.wire_fill.prefix + c.wire_fill.fill.repeat(c.wire_fill.count) + c.wire_fill.suffix : c.wire);
check("native mailbox: heads with the native mailbox (relayDecodeToHostWith)", () => {
  const readers = { strict: { mailbox: false }, mailbox: { mailbox: true }, native_mail: { mailbox: false, nativeMailbox: true }, both: { mailbox: true, nativeMailbox: true } };
  const head = (h) => (h ? { mailboxId: h.mailbox_id, head: h.head } : null);
  let natives = 0;
  for (const c of mcalls.heads) {
    const read = () => m.relayDecodeToHostWith(fill(c), readers[c.reader]);
    if (c.code) {
      throwsCode(read, c.code);
      continue;
    }
    const got = read();
    eq(got.message.type, "heads", c.name);
    eq([got.mailbox, got.nativeMailbox], [head(c.accepts.mailbox), head(c.accepts.native_mailbox)], c.name);
    natives += got.nativeMailbox ? 1 : 0;
  }
  if (natives < 2) throw new Error(`${natives} native heads`);
  for (const sc of mcalls.scenarios) {
    for (const e of sc.events.filter((x) => x.event === "heads" && x.native_mail === true)) {
      const got = m.relayDecodeToHostWith(e.answer, { mailbox: e.host_senders === true, nativeMailbox: true });
      eq(got.nativeMailbox, head(e.expect.native_mailbox), sc.name);
    }
  }
});
check("native mailbox: natives' objects and puts (mailboxObjectHash, relayMailboxDecodeToStation, relayMailboxPut)", () => {
  for (const o of mcalls.native_objects) eq(m.mailboxObjectHash(str(o.object)), o.object_hash, o.label);
  let n = 0;
  for (const sc of mcalls.scenarios) {
    for (const e of sc.events.filter((x) => x.event === "native_put" && x.call)) {
      let read;
      try {
        read = m.relayMailboxDecodeToStation(e.call);
      } catch (err) {
        eq(e.expect.outcome, "dropped", sc.name);
        continue;
      }
      if (read.type === "native_mailbox_put") {
        const object = JSON.parse(e.call).object;
        eq(read.objectHash, m.mailboxObjectHash(read.objectJson), sc.name);
        eq([read.body.deviceId, read.body.id, read.body.sealedHash], [object.body.sender.device_id, object.body.id, object.body.sealed_hash], sc.name);
        n++;
      } else eq([read.type, e.expect.code], ["mailbox_put", "forbidden"], sc.name);
      if (e.answer) eq(m.relayMailboxAnswers(e.call, e.answer), "answers", sc.name);
    }
  }
  if (n < 30) throw new Error(`${n} natives' puts`);
  const object = str(mcalls.native_objects[0].object);
  const frame = m.relayMailboxPut("55aa5bab-e253-4b6c-a83f-c86e6b028aa1", object);
  const read = m.relayMailboxDecodeToStation(frame);
  eq([read.type, read.requestId, read.objectHash], ["native_mailbox_put", "55aa5bab-e253-4b6c-a83f-c86e6b028aa1", mcalls.native_objects[0].object_hash]);
  throwsCode(() => m.relayMailboxPut("not-an-id", object), "malformed");
});

// ---------------------------------------------------------------- recovery
const kit1 = () => m.RecoveryKit.read(unhex(rec.R_hex), rec.kit.account_id, rec.kit.genesis_hash, unhex(rec.kit.kit_tag_hex));
check("kit 1: tag, recovery key, X25519 key", () => {
  const kit = kit1();
  eq(hex(kit.kitTag()), rec.kit.kit_tag_hex);
  eq(hex(kit.recoveryKey().raw), hex(b64u(rec.recovery_key.pub)));
  eq(hex(kit.x25519Public()), rec.recovery_key_x25519_pub_hex);
  eq(hex(m.ed25519PublicToX25519(b64u(rec.recovery_key.pub))), rec.recovery_key_x25519_pub_hex);
  eq(m.hashFields([utf8("atem-r9-test-key"), utf8("recovery kit R")]), rec.R_hex);
});
check("a mistyped kit is refused", () => {
  const tag = unhex(rec.kit.kit_tag_hex);
  tag[0] ^= 1;
  throwsCode(() => m.RecoveryKit.read(unhex(rec.R_hex), rec.kit.account_id, rec.kit.genesis_hash, tag), "kit_tag_mismatch");
});
check("K backups: hash, open with kit 1, refused by kit 2", () => {
  const kb = rec.k_backup;
  eq(m.parseKBackup(str(kb.wire)).backupHash, kb.backup_hash);
  const keysOut = m.openKBackup(str(kb.wire), kit1());
  const plain = JSON.parse(kb.plain_jcs).keys;
  eq(keysOut.map((k) => k.kid), plain.map((k) => k.kid));
  eq(keysOut.map((k) => hex(k.k)), plain.map((k) => hex(b64u(k.k))));
  const kit2 = m.RecoveryKit.read(unhex(rec.kit_2.R_hex), rec.kit_2.kit.account_id, rec.kit_2.kit.genesis_hash, unhex(rec.kit_2.kit.kit_tag_hex));
  throwsCode(() => m.openKBackup(str(kb.wire), kit2), "backup_invalid");
  m.openKBackup(str(rec.kit_2.k_backup_resealed.wire), kit2);
  eq(m.parseKBackup(str(rec.k_backup_bad_ct.wire)).backupHash, rec.k_backup_bad_ct.backup_hash);
  throwsCode(() => m.openKBackup(str(rec.k_backup_bad_ct.wire), kit1()), "backup_invalid");
});
check("recovery entry hash", () => eq(m.signedObjectInfo(str(rec.recovery_entry.entry)).entryHash, rec.recovery_entry_hash));
check("restore: a substitute chain is refused by the kit's anchor", () => {
  const s = m.RestoreSession.read(unhex(rec.R_hex), rec.kit.account_id, rec.kit.genesis_hash, unhex(rec.kit.kit_tag_hex));
  throwsCode(() => s.attempt(rec.substitute_chain.entries.map(entry), str(rec.substitute_chain.backup.wire), [], NOW), "genesis_mismatch");
  eq(s.kStored(), false);
});
check("restore: no host reachable withholds; a host head confirms", () => {
  const s = m.RestoreSession.read(unhex(rec.R_hex), rec.kit.account_id, rec.kit.genesis_hash, unhex(rec.kit.kit_tag_hex));
  const entries = [...L, entry("KB7")];
  throwsCode(() => s.attempt(entries, str(rec.k_backup.wire), [], NOW), "no_host_reachable");
  eq(s.waitingForHosts(), ["host-a"]);
  // The handshake vector's host head is (6, E6): behind KB7's log, so the
  // log reaches it and the restore goes on to the backup KB7 names.
  const r = s.attempt(entries, str(rec.k_backup.wire), [{ initJson: str(hs.init), acceptJson: str(hs.accept) }], NOW);
  eq(r.head.seq, 7);
  eq(r.keys.map((k) => k.kid), ["b982533d", "1f2e3d4c"]);
  eq(s.kStored(), true);
  eq(s.mayRotateK("dev-newmac"), false);
});

// ----------------------------------------------------------------- channel
check("accept: th2 and sig_h", () => {
  eq(m.hostAcceptTh2(str(hs.init), str(hs.accept)), hs.th2_hex);
  eq(hex(m.signingInput("channel_host", unhex(hs.th2_hex))), hs.sig_h_input_hex);
  m.verifySignature("ed25519", unhex(hs.inputs.host_key_pub_hex), "channel_host", unhex(hs.th2_hex), unhex(hs.sig_h_hex));
  eq(m.verifyHostAccept(str(hs.init), str(hs.accept), logL()), head(hs.inputs.head));
});
check("a rewritten head fails sig_h", () => {
  const neg = hs.negative.find((n) => n.case === "tampered_head");
  const accept = { ...hs.accept, head: neg.head };
  eq(m.hostAcceptTh2(str(hs.init), str(accept)), neg.th2_hex);
  throwsCode(() => m.verifyHostAccept(str(hs.init), str(accept), logL()), "handshake_failed");
});
check("sig_c over th3", () => {
  eq(hex(m.signingInput("channel_client", unhex(hs.th3_hex))), hs.sig_c_input_hex);
  m.verifySignature("p256", unhex(hs.inputs.client_auth_pub_hex), "channel_client", unhex(hs.th3_hex), unhex(hs.sig_c_hex));
  const bad = unhex(hs.th3_hex);
  bad[0] ^= 1;
  throwsCode(() => m.verifySignature("p256", unhex(hs.inputs.client_auth_pub_hex), "channel_client", bad, unhex(hs.sig_c_hex)), "bad_signature");
});

// ----------------------------------------------------------- browser grant
check("browser grant: hash, issuer signature, sig_c", () => {
  const info = m.parseBrowserGrant(str(grant.grant));
  eq(info.grantHash, grant.grant_hash_hex);
  eq(info.issuer, "dev-phone");
  eq(info.ops, ["view"]);
  eq(info.sessionId, "ses-aaaaaaaaaaaa");
  eq(hex(m.signedObjectInfo(str(grant.grant)).signingInput), grant.signing_input_hex);
  m.verifySignedObject(str(grant.grant), "p256", unhex(keys["dev-phone"].auth.pub_hex));
  throwsCode(() => m.verifySignedObject(str(grant.grant), "p256", unhex(keys["dev-mac"].auth.pub_hex)), "bad_signature");
  m.verifySignature("p256", unhex(keys.browser.pub_hex), "channel_client", unhex(grant.th3_hex), unhex(grant.sig_c_hex));
});

// -------------------------------------------------------------------- push
const NOWP = push.verifier_now;
check("open hints verify and open for their device only", () => {
  push.open.forEach((h, i) => {
    const d = push.open_details[i];
    const hint = m.verifyPushHint(str(h), logL(), NOWP, "client");
    eq(hint.state(), { type: "open", deviceId: d.device_id, encKid: d.enc_kid, sealedHash: d.sealed_hash });
    eq(hex(m.signedObjectInfo(str(h)).signingInput), d.signing_input_hex);
    const store = new m.SoftwareKeyStore();
    store.insertX25519("enc", unhex(push.recipient_secrets[d.device_id]));
    const plain = JSON.parse(d.plain_jcs);
    eq(hint.open(store, "enc", d.device_id), { type: "approval", tool: plain.tool, summary: plain.summary });
    const other = d.device_id === "dev-phone" ? "dev-mac" : "dev-phone";
    throwsCode(() => hint.open(store, "enc", other), "malformed");
  });
});
// The task_status hints (designs/offline-tasks.md §4.4).
check("task_status hints verify and open for their sender only", () => {
  push.task_status.forEach((h, i) => {
    const d = push.task_status_details[i];
    const hint = m.verifyPushHint(str(h), logL(), NOWP, "client");
    eq(hint.state(), { type: "task_status", deviceId: d.device_id, encKid: d.enc_kid, sealedHash: d.sealed_hash });
    eq(hex(m.signedObjectInfo(str(h)).signingInput), d.signing_input_hex);
    hint.checkSealed();
    eq(hint.createdAt(), h.body.created_at);
    eq(hint.expiresAt(), h.body.expires_at);
    eq(hint.task(), { accountId: h.body.account_id, genesisHash: h.body.genesis_hash, hostId: h.body.host_id, hostTrustGen: h.body.host_trust_gen, hintId: h.body.hint_id });
    throwsCode(() => hint.approval(), "malformed");
    eq(JSON.parse(hint.ackJson()), push.task_status_acks[i]);
    const store = new m.SoftwareKeyStore();
    store.insertX25519("enc", unhex(push.recipient_secrets[d.device_id]));
    eq(hint.open(store, "enc", d.device_id), { type: "task_status", taskId: d.facts.task_id, status: d.facts.state, reason: d.facts.detail === "" ? null : m.itemReasonRead(d.facts.state, d.facts.detail) });
    const other = d.device_id === "dev-phone" ? "dev-mac" : "dev-phone";
    throwsCode(() => hint.open(store, "enc", other), "malformed");
  });
});
check("task_status hints: refusals, a later hint dominating, refused facts and acks", () => {
  const hints = push.task_status;
  for (const c of push.task_status_invalid) {
    for (const field of ["client", "relay"]) {
      const book = new m.PushHintBook();
      for (const i of c.book) book.offer(m.verifyPushHint(str(hints[i]), logL(), c.now, field));
      let got;
      try {
        got = book.offer(m.verifyPushHint(str(c.hint), logL(), c.now, field));
      } catch (e) {
        got = e.code;
      }
      eq(got, c[field], `${c.name} (${field})`);
    }
  }
  for (const seq of push.task_status_sequences) {
    const book = new m.PushHintBook();
    eq(seq.hints.map((i) => book.offer(m.verifyPushHint(str(hints[i]), logL(), NOWP, "relay"))), seq.verdicts, seq.name);
  }
  // Well signed and well sealed, but sealed facts the sender refuses:
  // verified and kept, refused at open.
  for (const c of push.task_status_invalid_facts) {
    for (const verifier of ["client", "relay"]) m.verifyPushHint(str(c.hint), logL(), NOWP, verifier);
    const hint = m.verifyPushHint(str(c.hint), logL(), NOWP, "client");
    hint.checkSealed();
    const store = new m.SoftwareKeyStore();
    store.insertX25519("enc", unhex(push.recipient_secrets[c.device_id]));
    throwsCode(() => hint.open(store, "enc", c.device_id), c.code);
  }
  // The unlock verifier refuses a task hint; an approval hint names no task.
  throwsCode(() => m.verifyUnlockHint(str(hints[0]), logL(), NOWP, "client"), "malformed");
  throwsCode(() => m.verifyPushHint(str(push.open[0]), logL(), NOWP, "client").task(), "malformed");
  // The ack entries, and those of the kind that don't read.
  const acks = hints.map((h) => m.verifyPushHint(str(h), logL(), NOWP, "client").ackJson());
  eq(m.parsePushAck(m.pushAckMessage(acks)), acks);
  eq(acks.map((a) => JSON.parse(a)), push.task_status_acks);
  for (const c of push.task_status_invalid_acks) throwsCode(() => m.pushAckMessage([str(c.ack)]), "malformed");
});
// The astation_message hints (designs/messages-and-tasks.md §4.3): an agent's
// message to the people in Astation, one hint to each member device holding
// manage; its own verifier and object, as an unlock's and a key need's.
check("astation_message hints verify and open for their recipient only", () => {
  eq(push.astation_message.length, 4);
  push.astation_message.forEach((h, i) => {
    const d = push.astation_message_details[i];
    const hint = m.verifyAstationMessageHint(str(h), logL(), NOWP, "client");
    eq(m.verifyAstationMessageHint(str(h), logL(), NOWP, "relay").json(), hint.json());
    eq(hex(m.signedObjectInfo(str(h)).signingInput), d.signing_input_hex);
    hint.checkSealed();
    eq(hint.createdAt(), h.body.created_at);
    eq(hint.expiresAt(), h.body.expires_at);
    eq(hint.hint(), { accountId: h.body.account_id, genesisHash: h.body.genesis_hash, hostId: h.body.host_id, hostTrustGen: h.body.host_trust_gen, hintId: h.body.hint_id });
    eq(hint.deviceId(), d.device_id);
    eq(hint.encKid(), d.enc_kid);
    eq(hint.sealedHash(), d.sealed_hash);
    eq(JSON.parse(hint.ackJson()), push.astation_message_acks[i]);
    const store = new m.SoftwareKeyStore();
    store.insertX25519("enc", unhex(push.recipient_secrets[d.device_id]));
    const plain = hint.open(store, "enc", d.device_id);
    eq({ message_id: plain.messageId, from_session: plain.fromSession ?? null, text: plain.text },
      { message_id: d.facts.message_id, from_session: d.facts.from_session ?? null, text: d.facts.text });
    const other = d.device_id === "dev-phone" ? "dev-mac" : "dev-phone";
    throwsCode(() => hint.open(store, "enc", other), "malformed");
  });
});
check("astation_message hints: refusals, sequences, refused facts, the other kinds and acks", () => {
  const hints = push.astation_message;
  eq(push.astation_message_invalid.length, 29);
  for (const c of push.astation_message_invalid) {
    for (const field of ["client", "relay"]) {
      const book = new m.PushHintBook();
      for (const i of c.book) book.offerAstationMessage(m.verifyAstationMessageHint(str(hints[i]), logL(), c.now, field));
      let got;
      try {
        got = book.offerAstationMessage(m.verifyAstationMessageHint(str(c.hint), logL(), c.now, field));
      } catch (e) {
        got = e.code;
      }
      eq(got, c[field], `${c.name} (${field})`);
    }
  }
  // Nothing dominates a message's hint: the same bytes again are
  // idempotent, another hint for the same message and device a duplicate.
  eq(push.astation_message_sequences.length, 6);
  for (const seq of push.astation_message_sequences) {
    const book = new m.PushHintBook();
    const verdicts = seq.hints.map((i) => {
      try {
        return book.offerAstationMessage(m.verifyAstationMessageHint(str(hints[i]), logL(), NOWP, "relay"));
      } catch (e) {
        return e.code;
      }
    });
    eq(verdicts, seq.verdicts, seq.name);
  }
  // Well signed and well sealed, but sealed facts the recipient refuses:
  // verified and kept, refused at open.
  eq(push.astation_message_invalid_facts.length, 11);
  for (const c of push.astation_message_invalid_facts) {
    for (const verifier of ["client", "relay"]) m.verifyAstationMessageHint(str(c.hint), logL(), NOWP, verifier);
    const hint = m.verifyAstationMessageHint(str(c.hint), logL(), NOWP, "client");
    hint.checkSealed();
    const store = new m.SoftwareKeyStore();
    store.insertX25519("enc", unhex(push.recipient_secrets[c.device_id]));
    throwsCode(() => hint.open(store, "enc", c.device_id), c.code);
  }
  // Each kind's verifier refuses the other kinds' hints (approvals and
  // task hints share verifyPushHint).
  const verifiers = {
    astation_message: m.verifyAstationMessageHint,
    unlock: m.verifyUnlockHint,
    key: m.verifyKeyHint,
    approval: m.verifyPushHint,
    task: m.verifyPushHint,
  };
  eq(push.astation_message_cross_kind.length, 9);
  for (const c of push.astation_message_cross_kind) {
    const hint = c.index === undefined ? push[c.from] : push[c.from][c.index];
    for (const verifier of ["client", "relay"]) {
      throwsCode(() => verifiers[c.verifier](str(hint), logL(), NOWP, verifier), c.code);
    }
  }
  // The ack entries, and those of the kind that don't read.
  const acks = hints.map((h) => m.verifyAstationMessageHint(str(h), logL(), NOWP, "client").ackJson());
  eq(m.parsePushAck(m.pushAckMessage(acks)), acks);
  eq(acks.map((a) => JSON.parse(a)), push.astation_message_acks);
  eq(push.astation_message_invalid_acks.length, 9);
  for (const c of push.astation_message_invalid_acks) throwsCode(() => m.pushAckMessage([str(c.ack)]), "malformed");
});
check("resolved and seen", () => {
  const r = m.verifyPushHint(str(push.resolved), logL(), NOWP, "client");
  eq(r.state(), { type: "resolved", reason: "answered_remote", resolvedAt: push.resolved.body.resolved_at });
  const seen = m.verifySeen(str(push.seen), logL());
  eq(seen.deviceId, "dev-phone");
  eq(seen.seenAt, push.seen.body.seen_at);
  eq(hex(m.signedObjectInfo(str(push.seen)).signingInput), push.seen_signing_input_hex);
  eq(m.seenInWindow(str(push.seen), logL(), push.open[0].body.created_at), true);
});
check("invalid hints are refused for their reason", () => {
  for (const verifier of ["client", "relay"]) {
    throwsCode(() => m.verifyPushHint(str(push.invalid[0].hint), logL(), NOWP, verifier), "skew");
    throwsCode(() => m.verifyPushHint(str(push.invalid[1].hint), logL(), NOWP, verifier), "invalid_times");
    throwsCode(() => m.verifyPushHint(str(push.invalid[2].hint), logL(), NOWP, verifier), "invalid_times");
  }
  const book = new m.PushHintBook();
  eq(book.offer(m.verifyPushHint(str(push.open[0]), logL(), NOWP, "client")), "accepted");
  eq(book.offer(m.verifyPushHint(str(push.open[0]), logL(), NOWP, "client")), "idempotent");
  throwsCode(() => book.offer(m.verifyPushHint(str(push.invalid[3].hint), logL(), NOWP, "client")), "duplicate");
});
check("a resolved dominates its opens in either order", () => {
  const book = new m.PushHintBook();
  eq(book.offer(m.verifyPushHint(str(push.resolved), logL(), NOWP, "client")), "accepted");
  eq(book.offer(m.verifyPushHint(str(push.open[0]), logL(), NOWP, "client")), "ignored_after_resolved");
  eq(book.isResolved(m.verifyPushHint(str(push.open[1]), logL(), NOWP, "client").approval()), true);
});
check("tampered created_at fails the signature", () => {
  const h = JSON.parse(str(push.open[0]));
  h.body.created_at += 1;
  throwsCode(() => m.verifyPushHint(str(h), logL(), NOWP, "client"), "bad_signature");
});
check("acks round trip", () => {
  const hint = m.verifyPushHint(str(push.open[0]), logL(), NOWP, "client");
  const message = m.pushAckMessage([hint.ackJson()]);
  eq(m.parsePushAck(message), [hint.ackJson()]);
});
check("schedule from the signed created_at, and the 15 s guard", () => {
  for (const [vec, sent] of [[push.open_g75, false], [push.open_g75001, true]]) {
    const hint = m.verifyPushHint(str(vec), logL(), vec.body.created_at, "client");
    const mobile = { deviceClass: "mobile", connected: false, immediateMobile: false };
    const stages = m.pushStages(hint.createdAt(), mobile);
    eq(stages, [{ stage: "mobile", due: hint.createdAt() + 60000, providerPush: true }]);
    eq(m.pushSendNow("mobile", stages[0].due, stages[0].due, hint.expiresAt(), false, false), sent);
    eq(m.pushGuard(hint.expiresAt()), hint.expiresAt() - 15000);
  }
  const created = push.open[0].body.created_at;
  const desktop = { deviceClass: "desktop", connected: false, immediateMobile: false };
  eq(m.pushStages(created, desktop), [{ stage: "desktop_os", due: created, providerPush: true }]);
  eq(m.pushSendNow("mobile", created + 60000, created + 60000, push.open[0].body.expires_at, false, true), false);
  eq(m.pushNextDue(created, push.open[0].body.expires_at, desktop, ["desktop_os"], created), undefined);
});

const pairing = load("r9-vectors-pairing");
check("verifyCommit host_trust_gen (r9-vectors-pairing)", () => {
  for (const c of pairing.verify_commit.valid) eq(m.verifyCommitHostTrustGen(c.raw), c.host_trust_gen, c.case);
  for (const c of pairing.verify_commit.invalid) {
    let refused = false;
    try {
      m.verifyCommitHostTrustGen(c.raw);
    } catch (e) {
      refused = e.kind !== undefined || e.code !== undefined;
    }
    if (!refused) throw new Error(`${c.case} was accepted`);
  }
});

// ----------------------------------------------------------------- framing
// The prompt framing (delegated host-work design III.2) over
// designs/protocol/fixtures/host-work/: the escaping and the marker check,
// the Unicode version they are pinned to, the preflight size check and (a
// test-vectors build only) the rendering, byte for byte, the host-result
// header's included (framing-host-result-v1.json).
const loadWork = (name) => JSON.parse(readFileSync(join(fixturesDir, "host-work", `${name}.json`), "utf8"));
const framing = loadWork("prompt-framing-v1");
const framingSize = loadWork("framing-size-v1");
const framingHost = loadWork("framing-host-result-v1");
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
// A tag's 60 bits as written (XXXX-XXXX-XXXX, Crockford base32): a BigInt,
// which is what the binding takes (60 bits don't fit a JS number).
const tagBitsOf = (tag) =>
  [...tag.replaceAll("-", "")].reduce((bits, c) => {
    const i = CROCKFORD.indexOf(c);
    if (i < 0) throw new Error(`not a tag character: ${c}`);
    return (bits << 5n) | BigInt(i);
  }, 0n);
const sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");
const snapshot = (kind, id, version, text) => ({ kind, id, version, digest: sha256Hex(text), text });
// framingCheckedLen of a text, an optional mark (a host-work MarkTask object)
// and snapshots (host-work ContextSnapshot objects): the complete inputs.
const checkedLen = (text, mark, context) => m.framingCheckedLen(text, mark === undefined ? undefined : str(mark), str(context));
const LINE_BREAK = /[\n\r\v\f\u0085\u2028\u2029]/;
check("framing: Unicode version, escape cases, marker check (III.2)", () => {
  eq(m.framingUnicodeVersion(), framing.unicode_version, "Unicode version");
  eq(framing.unicode_version, "18.0.0");
  eq(framing.escape.length, 57);
  for (const c of framing.escape) {
    const r = m.framingEscape(c.text);
    eq(r.escaped, c.escaped, c.name);
    eq(r.barsAdded, c.bars_added, c.name);
    // The marker check on each line (after the bars it already starts with)
    // agrees with where the escaping put its bars.
    const folding = c.text.split(LINE_BREAK).filter((line) => m.framingFoldsToMarker(line.replace(/^\|+/, ""))).length;
    eq(folding, c.bars_added, `${c.name}: lines that fold`);
  }
  for (const line of ["[atem]", "  [ATEM x", "[\u0410\u0422\u0415\u041c]", "[a\ufe0ftem]"]) eq(m.framingFoldsToMarker(line), true, line);
  for (const line of ["", "x[atem]", "[ atem]", "|[atem]", "[atom]"]) eq(m.framingFoldsToMarker(line), false, line);
});
check("framing: rendered prompts byte for byte, tags from their bits (vectors only)", () => {
  const bits = tagBitsOf(framing.tag);
  eq(framing.prompts.length, 12);
  for (const p of framing.prompts) {
    const rendered = m.framingRenderForVectors(str(p.input), bits);
    eq(rendered, p.rendered, p.name);
    eq(Buffer.byteLength(rendered, "utf8"), p.bytes, `${p.name}: bytes`);
  }
  // Every tag of the vectors renders the prompt with that tag, on Atem's own
  // lines only (the sender's text is not touched, even where it holds the
  // vectors' tag).
  const first = framing.prompts[0];
  const old = `[atem ${framing.tag}] `;
  for (const t of framing.tags) {
    const fresh = `[atem ${t.tag}] `;
    const expected = first.rendered
      .split("\n")
      .map((line) => (line.startsWith(old) ? fresh + line.slice(old.length) : line))
      .join("\n");
    eq(m.framingRenderForVectors(str(first.input), BigInt(`0x${t.bits}`)), expected, t.bits);
  }
  // What the core refuses, and what is no input, is refused: a snapshot whose
  // text doesn't match its digest is never rendered.
  const input = JSON.parse(str(framing.prompts[2].input));
  m.framingRenderForVectors(str(input), 1n);
  const tampered = JSON.parse(str(input));
  tampered.context[0].text = "not what the digest says";
  throwsCode(() => m.framingRenderForVectors(str(tampered), 1n), "malformed");
  const headless = JSON.parse(str(input));
  delete headless.header;
  throwsCode(() => m.framingRenderForVectors(str(headless), 1n), "malformed");
});
check("framing: the host-result header's prompts byte for byte, its refusals and its size (vectors only)", () => {
  // Another host's reply names that host and no session; the file's tag,
  // rule line and Unicode version are prompt-framing-v1.json's.
  for (const key of ["tag", "rule", "unicode_version"]) eq(framingHost[key], framing[key], key);
  const bits = tagBitsOf(framingHost.tag);
  eq(framingHost.prompts.length, 4);
  for (const p of framingHost.prompts) {
    const h = p.input.header;
    eq(h.kind, "host_result", p.name);
    eq("session" in h, false, `${p.name}: no session`);
    const rendered = m.framingRenderForVectors(str(p.input), bits);
    eq(rendered, p.rendered, p.name);
    eq(Buffer.byteLength(rendered, "utf8"), p.bytes, `${p.name}: bytes`);
    // The agreed first line, from the input's own verified fields.
    const first = framingHost.first_line.split("<task_id>").join(h.task_id).split("host:<host_id>").join(h.sender);
    eq(rendered.split("\n")[0], `[atem ${framingHost.tag}] ${first}`, `${p.name}: first line`);
  }
  // What is never rendered: a host result naming a session, a sender that
  // isn't a host principal, and anything but another host's reply as the
  // runtime delivers it (a context read back, a closing line, a mark, a
  // screenshot).
  eq(framingHost.refused.length, 12);
  for (const r of framingHost.refused) throwsCode(() => m.framingRenderForVectors(str(r.input), bits), r.code);
  // The longest first and last lines are within the worst case the size
  // checks count, which is prompt-framing-v1.json's: the bound doesn't move.
  const size = framingHost.size;
  eq(size.worst_case_lines, framing.size.worst_case_lines, "the worst case");
  const outer = (rendered) => {
    const lines = rendered.split("\n");
    return Buffer.byteLength(lines[0], "utf8") + 1 + Buffer.byteLength(lines[lines.length - 1], "utf8") + 1;
  };
  eq(Math.max(...framingHost.prompts.map((p) => outer(p.rendered))), size.longest_host_result_lines, "the longest lines");
  eq(size.longest_host_result_lines < size.worst_case_lines, true, "within the worst case");
});
check("framing: the size section (typical, worst, worst with a mark, at the bound)", () => {
  const size = framing.size;
  const vault = (id, version, n) => snapshot("vault", id, version, "c".repeat(n));
  // A typical task: 5,120 bytes of context, a 1,024-byte prompt.
  eq(checkedLen("t".repeat(1024), undefined, [vault("api-contract", 3, 5120)]) - 1024 - 5120, size.typical.checked_atem_bytes, "typical");
  // The worst: eight 1,000-byte contexts with 128-byte ids and 16-digit
  // versions, a 1,000-byte prompt.
  const worst = Array.from({ length: 8 }, (_, i) => snapshot("memory", `${i}${"m".repeat(127)}`, 9007199254740991, "c".repeat(1000)));
  const text = "t".repeat(1000);
  eq(checkedLen(text, undefined, worst) - 1000 - 8 * 1000, size.worst.checked_atem_bytes, "worst");
  // The same with a mark (the vectors' own, with a 128-byte mark id).
  const mark = { ...framing.prompts.find((p) => p.input.mark !== undefined).input.mark, mark_id: "k".repeat(128) };
  eq(checkedLen(text, mark, worst), size.worst_mark.checked_bytes, "worst with a mark");
  // At the bound: one byte more is over it.
  const n = size.at_bound.context_bytes;
  const at = (k) => checkedLen("x", undefined, [snapshot("vault", "c", 1, "y".repeat(k))]);
  eq(at(n), size.at_bound.checked_len, "at the bound");
  eq(at(n), framingSize.max_prompt_bytes, "exactly the bound");
  eq(at(n + 1), framingSize.max_prompt_bytes + 1, "one byte over");
});
check("framing: every framing-size-v1 case with its complete inputs", () => {
  eq(framingSize.max_prompt_bytes, 32768);
  eq(framingSize.attachment_reserve, 4096);
  if (framingSize.cases.length < 10) throw new Error(`only ${framingSize.cases.length} cases`);
  for (const c of framingSize.cases) eq(checkedLen(c.text, c.mark, c.context), c.checked_len, c.name);
  // What the preflight takes is exactly the host-work shapes: anything else
  // is refused, never read loosely.
  const okContext = str([snapshot("vault", "a", 1, "x")]);
  eq(m.framingCheckedLen("t", undefined, "[]") > 0, true);
  eq(m.framingCheckedLen("t", undefined, okContext) > 0, true);
  const dup = okContext.replace('"id":"a"', '"id":"a","id":"b"');
  const float = okContext.replace('"version":1', '"version":1.5');
  if (dup === okContext || float === okContext) throw new Error("the refusal inputs changed nothing");
  throwsCode(() => m.framingCheckedLen("t", undefined, "["), "not_strict_json");
  throwsCode(() => m.framingCheckedLen("t", undefined, dup), "not_strict_json");
  throwsCode(() => m.framingCheckedLen("t", undefined, float), "not_strict_json");
  for (const context of ["{}", "null", '[{"kind":"vault","id":"a","version":1,"digest":"d"}]', '[{"kind":"notes","id":"a","version":1,"digest":"d","text":"x"}]']) {
    throwsCode(() => m.framingCheckedLen("t", undefined, context), "malformed");
  }
  for (const mark of ["null", "{}", "[]", '{"mark_id":"m"}']) throwsCode(() => m.framingCheckedLen("t", mark, "[]"), "malformed");
});

// --------------------------------------------------------------- host work
// A task's result_id (host-work-v1 §11.5) over
// designs/protocol/fixtures/host-work/requests-v1.json: the known answers
// (`result_ids`) and an app's own reply check on each `answers` case (a reply
// answers its reply_query only with the asked task's result_id; no reply yet
// always does). The connection applies the same check to every result it reads.
const requests = loadWork("requests-v1");
check("host work: result_id known answers and the reply check (§11.5)", () => {
  eq(requests.result_ids.length, 2);
  for (const c of requests.result_ids) eq(m.hostWorkResultId(c.task_id), c.result_id, c.name);
  const replies = requests.answers.filter((c) => c.result.result.kind === "reply" && c.request.data.op === "reply_query");
  eq(replies.length, 7);
  for (const c of replies) {
    const reply = c.result.result.reply;
    eq(reply === null || reply.result_id === m.hostWorkResultId(c.request.data.task_id), c.answers, c.name);
  }
});
// Every request case read as the core reads it (what sendJson seals). And every
// answers case correlated as the connection correlates a result it reads.
check("host work: request vectors and result correlation", () => {
  for (const c of requests.cases) eq(m.hostWorkRequestValid(c.raw !== undefined ? c.raw : str(c.message)), c.valid, c.name);
  for (const name of ["enqueue_to_a_group", "enqueue_with_a_mark", "approved_profile_launch_workspace_id", "approved_profile_launch_workspace_path", "approved_profile_launch_workspace_create", "workspace_list", "workspace_browse_root", "workspace_delete", "agent_options", "launch_report", "launch_sign_in_code", "launch_with_auth_none", "launch_with_auth_and_model"]) {
    if (!requests.cases.some((c) => c.name === name && c.valid)) throw new Error(`${name} missing`);
  }
  // A launch without its workspace isn't sealed any more (host.workspaces).
  for (const name of ["approved_profile_launch_without_workspace", "launch_without_workspace_is_refused"]) {
    if (!requests.cases.some((c) => c.name === name && !c.valid)) throw new Error(`${name} missing`);
  }
  eq(m.hostWorkRequestValid("not json"), false);
  eq(requests.answers.length, 61);
  for (const c of requests.answers) eq(m.hostWorkResultAnswers(str(c.request), str(c.result)), c.answers, c.name);
  // Read as strictly as the connection reads a record: a duplicate key
  // (here a wrong `re` before the right one) is no result.
  const answering = requests.answers.find((c) => c.answers);
  const doubled = '{"re":"99999999-9999-4999-8999-999999999999",' + str(answering.result).slice(1);
  eq(m.hostWorkResultAnswers(str(answering.request), doubled), false, "a duplicate key");
});

// A reply_query of a task (host-work-v1 §4 "Reply"): the request reads and
// its UUID v5, uppercase, version 3 and variant forms don't; no reply yet and
// a reply in each state answer it, each with the task's own result_id; another
// task's reply, the same reply to a work_query and a task's status to the
// reply_query answer nothing.
check("host work: a task's replies answer its reply_query (§4)", () => {
  const named = (list, name) => {
    const c = requests[list].find((x) => x.name === name);
    if (!c) throw new Error(`${name} missing`);
    return c;
  };
  for (const [name, valid] of [
    ["reply_query", true],
    ["reply_query_task_id_version_5", false],
    ["reply_query_task_id_upper_case", false],
    ["reply_query_task_id_version_3", false],
    ["reply_query_task_id_variant", false],
  ]) {
    eq(named("cases", name).valid, valid, name);
    eq(m.hostWorkRequestValid(str(named("cases", name).message)), valid, name);
  }
  const task = named("cases", "reply_query").message.data.task_id;
  for (const [name, state] of [
    ["null_reply_answers", null],
    ["reply_publishing_answers_its_task", "publishing"],
    ["reply_submitted_answers_its_task", "submitted"],
    ["reply_refused_answers_its_task", "refused"],
    ["reply_dropped_answers_its_task", "submitted"],
  ]) {
    const c = named("answers", name);
    eq(c.request.data.op, "reply_query", name);
    eq(c.request.data.task_id, task, name);
    const reply = c.result.result.reply;
    if (state === null) eq(reply, null, name);
    else {
      eq(reply.state, state, name);
      eq(reply.result_id, m.hostWorkResultId(task), name);
    }
    eq(m.hostWorkResultAnswers(str(c.request), str(c.result)), true, name);
  }
  eq(named("answers", "reply_dropped_answers_its_task").result.result.reply.dropped, true);
  for (const name of [
    "reply_for_another_task_does_not_answer",
    "a_reply_does_not_answer_a_work_query",
    "an_item_does_not_answer_a_reply_query",
  ]) {
    const c = named("answers", name);
    eq(c.request.data.task_id, task, name);
    eq(m.hostWorkResultAnswers(str(c.request), str(c.result)), false, name);
  }
});

// Every reply result of the vectors (results, host-work-v1 §4 "Reply")
// through hostWorkResultAnswers, as the answer to the reply_query of the task
// (reply_query, whose id and host every
// result names): as written, a case answers exactly when it is valid and its
// result_id is the task's (reply_submitted's and reply_dropped's
// name no task, so they don't); moved to the task's result_id (each
// case whose own is a lowercase UUID v5: not the two about the id's form),
// exactly when it is valid.
check("host work: reply results read as the core reads them (§4)", () => {
  const request = requests.cases.find((c) => c.name === "reply_query").message;
  const derived = m.hostWorkResultId(request.data.task_id);
  const replies = requests.results.filter((c) => c.result.result.kind === "reply");
  eq(replies.length, 13);
  let moved = 0;
  for (const c of replies) {
    const id = c.result.result.reply.result_id;
    eq(m.hostWorkResultAnswers(str(request), str(c.result)), c.valid && id === derived, c.name);
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id)) {
      const result = JSON.parse(str(c.result));
      result.result.reply.result_id = derived;
      eq(m.hostWorkResultAnswers(str(request), str(result)), c.valid, `${c.name}: as the task's`);
      moved++;
    }
  }
  eq(moved, 11);
});

// Every item result of the vectors (results,
// designs/messages-and-tasks.md §4.2) through hostWorkResultAnswers, as the
// answer to the work_query of its own task (work_query, whose id and host
// every result names, with the item's id): it answers exactly when it is
// valid.
check("host work: item results read as the core reads them", () => {
  const query = requests.cases.find((c) => c.name === "work_query").message;
  eq(m.hostWorkRequestValid(str(query)), true, "work_query");
  const results = requests.results.filter((c) => c.result.result.kind === "item");
  eq(results.length, 12);
  for (const c of results) {
    const request = JSON.parse(str(query));
    request.data.task_id = c.result.result.item.id;
    eq(m.hostWorkResultAnswers(str(request), str(c.result)), c.valid, c.name);
  }
});

// Every workspaces, browse, workspace_deleted, launch and launch_report
// result of the vectors (results; host.workspaces, host.agent_options)
// through hostWorkResultAnswers, as the answer to its request
// (workspace_list, workspace_browse_subdirectory, workspace_delete,
// recover_launch and launch_report, whose id, host, directory, workspace and
// launch every result of that kind names): it answers exactly when it is
// valid. A launch's refusal is a string: settings_args (the agent's
// arguments passing --settings, in every mode) apart from settings_key (a
// key found in settings), and codex_args (Codex's arguments that would take
// a credentials launch past the key proxy).
check("host work: workspace results read as the core reads them (host.workspaces)", () => {
  for (const [kind, name, count] of [
    ["workspaces", "workspace_list", 78],
    ["browse", "workspace_browse_subdirectory", 45],
    ["workspace_deleted", "workspace_delete", 6],
    ["launch", "recover_launch", 22],
    ["launch_report", "launch_report", 79],
  ]) {
    const request = requests.cases.find((c) => c.name === name).message;
    eq(m.hostWorkRequestValid(str(request)), true, name);
    const results = requests.results.filter((c) => c.result.result.kind === kind);
    eq(results.length, count, kind);
    eq(results.some((c) => c.valid), true, `${kind}: a valid result`);
    for (const c of results) eq(m.hostWorkResultAnswers(str(request), str(c.result)), c.valid, c.name);
  }
  const refused = requests.results
    .filter((c) => c.valid && c.result.result.kind === "launch_report" && c.result.result.report.refusal === "settings_args")
    .map((c) => [c.result.result.report.auth.mode, c.result.result.report.auth.check]);
  eq(refused, [["oauth", "refused"], ["credentials", "refused"], ["none", "refused"], ["env", "refused"]], "settings_args");
});

// work_interrupt's rollback (host.interrupt_rollback; owner decision
// 2026-12-15, for Astation's agreement) and every gate case: whether a host
// whose welcome lists `features` takes the named request, as sendJson checks
// it before sealing (its op's feature, and each gated form's own: rollback
// needs host.interrupt_rollback beside host.work).
// hostWorkInterruptRollbackAllowed holds only with both listed.
check("host work: the gates, work_interrupt's rollback among them", () => {
  const named = (name) => {
    const c = requests.cases.find((x) => x.name === name);
    if (!c) throw new Error(`${name} missing`);
    return c;
  };
  eq(named("work_interrupt_with_rollback").valid, true);
  for (const name of ["work_interrupt_rollback_of_itself", "work_interrupt_rollback_task_id_must_be_uuid_v4", "work_interrupt_rollback_unknown_field", "work_interrupt_rollback_null"]) {
    eq(named(name).valid, false, name);
  }
  eq(requests.gates.length, 8);
  for (const g of requests.gates) {
    eq(m.hostWorkRequestAvailable(str(named(g.request).message), g.features), g.available, g.name);
  }
  eq(m.hostWorkRequestAvailable("not json", ["host.work"]), false, "not json");
  eq(m.hostWorkInterruptRollbackAllowed(["host.work", "host.interrupt_rollback"]), true, "both features");
  eq(m.hostWorkInterruptRollbackAllowed(["host.work"]), false, "host.work alone");
  eq(m.hostWorkInterruptRollbackAllowed(["host.interrupt_rollback"]), false, "host.interrupt_rollback alone");
  eq(m.hostWorkInterruptRollbackAllowed([]), false, "none");
});

// A work_interrupt refused for its rollback part (host-work-v1 §11.2;
// agreed with Astation, #120 7808168877): each rollback_refusals case's
// verdict is hostWorkRollbackRefused's (the stop alone would be served), and
// the host's own reasons are hostWorkRollbackRefusalTexts' after its prefix.
check("host work: rollback refusals", () => {
  eq(requests.rollback_refusals.length, 9);
  for (const c of requests.rollback_refusals) {
    eq(m.hostWorkRollbackRefused(c.detail), c.rollback_refused, c.name);
  }
  const texts = m.hostWorkRollbackRefusalTexts();
  const detail = (name) => requests.rollback_refusals.find((c) => c.name === name).detail;
  eq(detail("rollback_of_a_rollback"), texts.prefix + texts.rollbackOfARollback, "rollback_of_a_rollback");
  eq(detail("already_rolled_back"), texts.prefix + texts.alreadyRolledBack, "already_rolled_back");
});

// ------------------------------------------------------------------- items
// Items of v0.20.0 (designs/messages-and-tasks.md) over
// designs/protocol/fixtures/host-work/items-v1.json: a message or a task,
// its eight statuses and their reasons, an item's status and an activity
// entry as an app reads them, addresses, a channel request's target, and
// the eight requests (work_resume, work_done, work_cancel, work_query,
// message_publish, message_query, work_interrupt and activity_list) with
// their results and activity_changed. A refused value is `malformed` with
// the core's reason (the vectors' `why`) as its detail.
const items = loadWork("items-v1");
const refusedFor = (f, why, what) => {
  try {
    f();
  } catch (e) {
    if (e.code === "malformed" && e.detail === why) return;
    throw new Error(`${what}: expected malformed/${why}, got ${e.code}/${e.detail}`);
  }
  throw new Error(`${what}: expected malformed/${why}, nothing thrown`);
};
// What was read, written again as the vectors write it.
const reasonObject = (r) => {
  const out = { name: r.kind };
  if (r.host != null) out.host = r.host;
  if (r.k != null) {
    out.k = r.k;
    out.n = r.n;
  }
  if (r.sessions.length > 0) out.sessions = r.sessions;
  if (r.turnOver != null) out.turn_over = r.turnOver;
  return out;
};
const itemObject = (i) => {
  const out = { id: i.id, kind: i.kind, status: i.status, n: i.n, at: i.at };
  if (i.reason != null) out.reason = i.reason.text;
  if (i.content != null) {
    out.text = i.content.text;
    out.context = i.content.context.map((c) => JSON.parse(c));
    if (i.content.fromSession != null) out.from_session = i.content.fromSession;
  }
  return out;
};
const entryObject = (e) => {
  const out = { seq: e.seq, id: e.id, kind: e.kind, status: e.status, n: e.n, created_at: e.createdAt, changed_at: e.changedAt, from: { sender: e.from.sender } };
  if (e.groupId != null) out.group_id = e.groupId;
  if (e.scheduleId != null) out.schedule_id = e.scheduleId;
  if (e.from.session != null) out.from.session = e.from.session;
  if (e.to.type === "astation") out.to = { astation: true };
  else out.to = e.to.sessions.length > 0 ? { host_id: e.to.hostId, sessions: e.to.sessions } : { host_id: e.to.hostId };
  if (e.reason != null) out.reason = e.reason.text;
  return out;
};
// The builder call for a `target` object's members; null for one the
// builders' arguments can't express (a member of another type or one they
// don't have, both forms or neither).
const targetBuilder = (t) => {
  if (t === null || typeof t !== "object" || Array.isArray(t)) return null;
  const known = ["account_id", "atem_device_id", "host_trust_gen", "session_id", "process_gen", "group_id", "repo", "session"];
  if (Object.keys(t).some((k) => !known.includes(k))) return null;
  const text = (k) => typeof t[k] === "string";
  if (!text("account_id") || !text("atem_device_id") || !Number.isSafeInteger(t.host_trust_gen)) return null;
  const aimed = ["session_id", "process_gen", "group_id", "repo", "session"].filter((k) => k in t);
  if ("session_id" in t || "process_gen" in t) {
    if (aimed.length !== 2 || !text("session_id") || !text("process_gen")) return null;
    return () => m.itemTargetSession(t.account_id, t.atem_device_id, t.host_trust_gen, t.session_id, t.process_gen);
  }
  if (!text("group_id") || aimed.some((k) => !text(k))) return null;
  return () => m.itemTargetGroup(t.account_id, t.atem_device_id, t.host_trust_gen, t.group_id, t.repo, t.session);
};
check("items: every status and reason reads as the vectors say (§5, §6)", () => {
  eq(items.statuses.length, 8);
  for (const c of items.statuses) {
    const status = m.itemStatusRead(c.status);
    eq(status, c.status);
    const info = m.itemStatusInfo(status);
    same({ status: info.name, finished_message: m.itemFinished("message", status), finished_task: m.itemFinished("task", status), receipt: info.inReceipt, message: info.message, task: info.task }, c, c.status);
  }
  for (const name of ["", "Sent", "done", "failed"]) eq(m.itemStatusRead(name) ?? null, null, name);
  throwsCode(() => m.itemStatusInfo("done"), "malformed");
  throwsCode(() => m.itemFinished("note", "completed"), "malformed");
  eq(items.reasons.length, 28);
  for (const c of items.reasons) {
    const reason = m.itemReasonRead(c.status, c.text);
    eq(reason.text, c.text);
    same(reasonObject(reason), c.reason, c.text);
  }
  // A text the table doesn't hold beside that status keeps its text.
  eq(items.reasons_unknown.length, 30);
  for (const c of items.reasons_unknown) {
    const reason = m.itemReasonRead(c.status, c.text);
    eq(reason.text, c.text);
    same(reasonObject(reason), { name: "unknown" }, c.text);
  }
  eq(items.reasons_refused.length, 10);
  for (const c of items.reasons_refused) {
    for (const s of items.statuses) eq(m.itemReasonRead(s.status, c.text) ?? null, null, `${c.name} beside ${s.status}`);
  }
});
check("items: items, entries and addresses read as the vectors say; targets are built (§3, §4, §12)", () => {
  eq(items.items.length, 26);
  for (const c of items.items) same(itemObject(m.itemRead(str(c.result.item))), c.result.item, c.name);
  // A sending host's own status of an item it sent, before the target's
  // first receipt: sent, relayed, or a cancelled it recorded, with n 0.
  const own = items.items.map((c) => m.itemRead(str(c.result.item))).filter((i) => Number(i.n) === 0);
  eq(own.length, 7);
  eq([...new Set(own.map((i) => i.status))].sort(), ["cancelled", "relayed", "sent"]);
  eq(items.items_refused.length, 47);
  for (const c of items.items_refused) refusedFor(() => m.itemRead(str(c.result.item)), c.why, c.name);
  throwsCode(() => m.itemRead('{"n":1,"n":2}'), "not_strict_json");
  // Of two statuses of one item on one host, the higher counter is kept.
  eq(m.itemReplaces(2, 1), true);
  eq(m.itemReplaces(1, 1), false);
  eq(m.itemReplaces(1, 2), false);
  eq(items.entries.length, 12);
  for (const c of items.entries) same(entryObject(m.activityEntryRead(str(c.entry))), c.entry, c.name);
  eq(items.entries_refused.length, 44);
  for (const c of items.entries_refused) refusedFor(() => m.activityEntryRead(str(c.entry)), c.why, c.name);
  eq(items.addresses.length, 15);
  for (const c of items.addresses) {
    const address = m.itemAddressParse(c.text);
    if (c.astation) {
      eq(address, { type: "astation" }, c.text);
      continue;
    }
    same({ type: address.type, group: address.group, host: address.host ?? null, repo: address.repo ?? null, session: address.session ?? null },
      { type: "group", group: c.group, host: c.host ?? null, repo: c.repo ?? null, session: c.session ?? null }, c.text);
    eq(m.itemAddressFormat(c.group, c.host, c.repo, c.session), c.text, `${c.text}: formatted`);
  }
  eq(m.itemAddressParse("Astation"), { type: "astation" }, "the word in any case");
  eq(items.addresses_refused.length, 27);
  for (const c of items.addresses_refused) refusedFor(() => m.itemAddressParse(c.text), c.why, c.text);
  refusedFor(() => m.itemAddressFormat("atem", undefined, "atem", undefined), "host", "a repo part with no host part");
  refusedFor(() => m.itemAddressFormat("astation", undefined, undefined, undefined), "group", "the word is no group");
  eq(items.targets.length, 6);
  for (const c of items.targets) eq(targetBuilder(c.target)(), m.canonicalJson(str(c.target)), c.name);
  // The refused targets the builders' arguments can express, each with its
  // reason; the others can't be asked of a builder at all.
  eq(items.targets_refused.length, 22);
  const built = [];
  for (const c of items.targets_refused) {
    const build = targetBuilder(c.target);
    if (build === null) continue;
    refusedFor(build, c.why, c.name);
    built.push(c.name);
  }
  eq(built.length, 10, `the refused targets a builder is asked for: ${built}`);
});
// A `work_interrupt` that carries a `rollback`: it needs
// `host.interrupt_rollback` beside its feature, and a gate names it with
// `rollback: true`.
const asksRollback = (c) => "rollback" in c.message.data;
check("items: the eight requests, their results and activity_changed (§4.2, §9, §12)", () => {
  const session = (data) => str({ type: "session", data });
  eq(items.requests.length, 13);
  for (const c of items.requests) {
    m.itemRequestCheck(str(c.message));
    eq(m.itemRequestAvailable(str(c.message), [c.feature]), !asksRollback(c), `${c.name}: its feature`);
    eq(m.itemRequestAvailable(str(c.message), [c.feature, "host.interrupt_rollback"]), true, `${c.name}: its feature and a rollback's`);
    eq(m.itemRequestAvailable(str(c.message), []), false, `${c.name}: no feature`);
  }
  eq(items.requests_refused.length, 47);
  for (const c of items.requests_refused) {
    refusedFor(() => m.itemRequestCheck(str(c.message)), c.why, c.name);
    eq(m.itemRequestAvailable(str(c.message), ["host.work", "host.activity"]), false, c.name);
  }
  eq(items.gates.length, 20);
  for (const g of items.gates) {
    const request = items.requests.find((c) => c.message.data.op === g.request && asksRollback(c) === (g.rollback === true));
    eq(m.itemRequestAvailable(str(request.message), g.features), g.available, str(g));
  }
  throwsCode(() => m.itemRequestCheck("not json"), "not_strict_json");
  refusedFor(() => m.itemRequestCheck(str(items.requests[0].message.data)), "not a session message", "a request's data alone");
  // A result as the Family event carries it: the whole session message.
  eq(items.results.length, 18);
  for (const c of items.results) {
    const read = m.itemResultRead(session(c.result));
    eq(read.id, c.result.id, c.name);
    eq(read.re, c.result.re, c.name);
    const body = read.result.type === "item"
      ? { kind: "item", item: itemObject(read.result.item) }
      : { kind: "activity", entries: read.result.page.entries.map(entryObject), next: read.result.page.next, more: read.result.page.more };
    same(body, c.result.result, c.name);
    refusedFor(() => m.itemResultRead(str(c.result)), "not a session message", c.name);
  }
  eq(items.results_refused.length, 19);
  for (const c of items.results_refused) refusedFor(() => m.itemResultRead(session(c.result)), c.why, c.name);
  eq(items.answers.length, 48);
  for (const c of items.answers) eq(m.itemResultAnswers(str(c.request), session(c.result)), c.answers, c.name);
  eq(items.activity_changed.length, 3);
  for (const c of items.activity_changed) {
    const changed = m.activityChangedRead(str(c.message));
    eq(changed.id, c.message.data.id, c.name);
    same(entryObject(changed.entry), c.message.data.entry, c.name);
  }
  eq(items.activity_changed_refused.length, 8);
  for (const c of items.activity_changed_refused) refusedFor(() => m.activityChangedRead(str(c.message)), c.why, c.name);
  // The typed sends: a connection that isn't attached refuses each
  // (`request`), its arguments converted first; the bindings' Rust tests
  // send them to a host.
  const conn = new m.ClientConnection("host-a", "native", "dev-phone", "dev-phone/auth", undefined, undefined);
  const task = items.requests[0].message.data.task_id;
  const decision = items.requests[0].message.data.request_id;
  throwsCode(() => conn.sendWorkResume(task, decision, 1000), "request");
  throwsCode(() => conn.sendWorkDone(task, decision, 1000), "request");
  throwsCode(() => conn.sendActivityList(undefined, 0, 1000), "request");
  throwsCode(() => conn.sendActivityList(undefined, -1, 1000), "malformed");
});
check("items: work_cancel, work_query, message_query and work_interrupt, answered with the one status shape (§4.2, §10)", () => {
  const session = (data) => str({ type: "session", data });
  // Each of the four with the feature a host lists to serve it.
  const features = { work_cancel: "host.work", work_query: "host.work", message_query: "host.messages", work_interrupt: "host.work" };
  const four = items.requests.filter((c) => c.message.data.op in features);
  eq(four.length, 6);
  for (const c of four) eq(c.feature, features[c.message.data.op], c.name);
  eq(four.filter((c) => c.message.data.op === "work_cancel").length, 2, "a cancel of a task, and one of a message");
  // An interrupt's rollback goes only to a host listing
  // host.interrupt_rollback too.
  const rollback = four.filter(asksRollback);
  eq(rollback.length, 1);
  eq(rollback[0].message.data.op, "work_interrupt");
  const asked = str(rollback[0].message);
  eq(m.itemRequestAvailable(asked, ["host.work", "host.interrupt_rollback"]), true);
  eq(m.itemRequestAvailable(asked, ["host.work"]), false);
  eq(m.itemRequestAvailable(asked, ["host.interrupt_rollback"]), false);
  eq(m.itemRequestAvailable(asked, ["host.reply", "host.interrupt_rollback"]), false);
  // The answers: the status of the item the request names.
  const answers = items.answers.filter((c) => c.request.data.op in features);
  eq(answers.length, 22);
  eq(answers.filter((c) => c.answers).length, 12);
  for (const c of answers) {
    eq(m.itemResultAnswers(str(c.request), session(c.result)), c.answers, c.name);
    if (!c.answers) continue;
    const read = m.itemResultRead(session(c.result));
    eq(read.result.type, "item", c.name);
    const d = c.request.data;
    eq(read.result.item.id, d.op === "message_query" ? d.message_id : d.task_id, c.name);
  }
  // A cancel names a task or a message; only a message's query brings a
  // message's content.
  const content = answers.filter((c) => c.result.result.item !== undefined && "text" in c.result.result.item);
  eq(content.map((c) => [c.request.data.op, c.answers]), [["message_query", true], ["work_cancel", false]]);
  eq(answers.some((c) => c.answers && c.request.data.op === "work_cancel" && c.result.result.item.kind === "message"), true);
  // The typed sends: a connection that isn't attached refuses each
  // (`request`); the bindings' Rust tests send them to a host.
  const conn = new m.ClientConnection("host-a", "native", "dev-phone", "dev-phone/auth", undefined, undefined);
  const task = rollback[0].message.data.task_id;
  const message = four.find((c) => c.message.data.op === "message_query").message.data.message_id;
  throwsCode(() => conn.sendWorkCancel(task, 1000), "request");
  throwsCode(() => conn.sendWorkQuery(task, 1000), "request");
  throwsCode(() => conn.sendMessageQuery(message, 1000), "request");
  throwsCode(() => conn.sendWorkInterrupt(task, undefined, 1000), "request");
  throwsCode(() => conn.sendWorkInterrupt(task, rollback[0].message.data.rollback.task_id, 1000), "request");
});

// --------------------------------------------------------------- schedules
// Schedules (designs/messages-and-tasks.md §16) over
// designs/protocol/fixtures/host-work/schedules-v1.json: a schedule and its
// runs as an app reads them, the four requests (schedule_list, schedule_get,
// schedule_put and schedule_act) with their results, and schedule_changed.
// Refusals are the items'.
const schedules = loadWork("schedules-v1");
// What was read, written again as the vectors write it. A due run's reason is
// its name in words.
const dueRunObject = (r) => ({ due_at: r.dueAt, reason: r.reason.replaceAll("_", " ") });
const runObject = (r) => {
  const out = { task_id: r.taskId, due_at: r.dueAt, status: r.status, at: r.at };
  if (r.reason != null) out.reason = r.reason.text;
  if (r.answer != null) out.answer = r.answer;
  return out;
};
const scheduleObject = (r) => {
  const out = {
    schedule_id: r.scheduleId, rev: r.rev, sender: r.sender, agent: { provider: r.agent.provider, cwd_label: r.agent.cwdLabel }, text: r.text,
    every_ms: r.everyMs, length_ms: r.lengthMs, run_ms: r.runMs, starts_at: r.startsAt, ends_at: r.endsAt, state: r.state.type,
    asks_renewal: r.asksRenewal, may_renew: r.mayRenew, done: r.done, failed: r.failed, missed: r.missed, failures: r.failures,
  };
  if (r.agent.session != null) out.agent.session = { session_id: r.agent.session.sessionId, process_gen: r.agent.session.processGen };
  if (r.state.type === "paused") out.reason = r.state.reason.replaceAll("_", " ");
  if (r.state.type === "ended") {
    const by = r.state.by;
    out.ended = { at: r.state.at, by: by.type === "member" ? `member:${by.deviceId}` : by.type };
  }
  if (r.nextAt != null) out.next_at = r.nextAt;
  if (r.waits != null) out.waits = dueRunObject(r.waits);
  if (r.last != null) out.last = runObject(r.last);
  if (r.lastMissed != null) out.last_missed = dueRunObject(r.lastMissed);
  return out;
};
check("schedules: each reads as the vectors say, and what one may hold (§16.6, §16.7)", () => {
  eq(schedules.schedules.length, 17);
  for (const c of schedules.schedules) same(scheduleObject(m.scheduleRead(str(c.schedule))), c.schedule, c.name);
  eq(schedules.schedules_refused.length, 82);
  for (const c of schedules.schedules_refused) refusedFor(() => m.scheduleRead(str(c.schedule)), c.why, c.name);
  throwsCode(() => m.scheduleRead('{"rev":1,"rev":2}'), "not_strict_json");
  const [hour, day] = [3600000, 86400000];
  same(m.scheduleLimits(), {
    everyMinMs: hour, everyMaxMs: 30 * day, lengthMinMs: day, lengthMaxMs: 90 * day, runMinMs: 60000, runMaxMs: day,
    startAheadMaxMs: 30 * day, textBytes: 17408, schedules: 20,
  }, "limits");
  for (const text of ["Run the tests.\n\tAll of them.", "x".repeat(17408)]) eq(m.scheduleTextOk(text), true, text.slice(0, 20));
  for (const text of ["", " \n", "a\rb", "x".repeat(17409)]) eq(m.scheduleTextOk(text), false, text.slice(0, 20));
});
check("schedules: the four requests (§16.5)", () => {
  eq(schedules.requests.length, 13);
  for (const c of schedules.requests) {
    m.itemRequestCheck(str(c.message));
    eq(m.itemRequestAvailable(str(c.message), [c.feature]), true, c.name);
  }
  eq(schedules.requests_refused.length, 58);
  for (const c of schedules.requests_refused) {
    refusedFor(() => m.itemRequestCheck(str(c.message)), c.why, c.name);
    eq(m.itemRequestAvailable(str(c.message), ["host.schedules"]), false, c.name);
  }
  eq(schedules.gates.length, 8);
  for (const g of schedules.gates) {
    const request = schedules.requests.find((c) => c.message.data.op === g.request);
    eq(m.itemRequestAvailable(str(request.message), g.features), g.available, str(g));
  }
  // The typed sends: a connection that isn't attached refuses each
  // (`request`), its arguments converted first; the bindings' Rust tests
  // send them to a host.
  const conn = new m.ClientConnection("host-a", "native", "dev-phone", "dev-phone/auth", undefined, undefined);
  const put = schedules.requests.find((c) => c.message.data.op === "schedule_put").message.data;
  const timing = { everyMs: put.timing.every_ms, lengthMs: put.timing.length_ms, firstAt: put.timing.first_at };
  const session = { sessionId: put.session.session_id, processGen: put.session.process_gen };
  const sendPut = (rev, t, s) => conn.sendSchedulePut(put.schedule_id, put.request_id, rev, put.text, put.run_ms, t, s, 1000);
  throwsCode(() => conn.sendScheduleList(1000), "request");
  throwsCode(() => conn.sendScheduleGet(put.schedule_id, 1000), "request");
  throwsCode(() => sendPut(0, timing, session), "request");
  throwsCode(() => sendPut(1, { ...timing, firstAt: undefined }, undefined), "request");
  throwsCode(() => sendPut(1, undefined, undefined), "request");
  throwsCode(() => sendPut(-1, undefined, undefined), "malformed");
  throwsCode(() => sendPut(0, { ...timing, every: 1 }, session), "malformed");
  throwsCode(() => sendPut(0, timing, { sessionId: session.sessionId }), "malformed");
  for (const act of ["pause", "resume", "renew", "let_end", "end"]) {
    throwsCode(() => conn.sendScheduleAct(put.schedule_id, put.request_id, 1, act, 1000), "request");
  }
  throwsCode(() => conn.sendScheduleAct(put.schedule_id, put.request_id, 1, "stop", 1000), "malformed");
});
check("schedules: the requests' results and schedule_changed (§16.5)", () => {
  const session = (data) => str({ type: "session", data });
  eq(schedules.results.length, 8);
  let details = 0;
  for (const c of schedules.results) {
    const read = m.itemResultRead(session(c.result));
    eq(read.re, c.result.re, c.name);
    const r = read.result;
    let body;
    if (r.type === "schedules") body = { kind: "schedules", schedules: r.schedules.map(scheduleObject) };
    else {
      eq(r.type, "schedule", c.name);
      body = { kind: "schedule", schedule: scheduleObject(r.schedule) };
      if (r.detail != null) {
        details++;
        body.text = r.detail.text;
        body.runs = r.detail.runs.map(runObject);
      }
    }
    same(body, c.result.result, c.name);
  }
  eq(details, 2, "a get's answers");
  eq(schedules.results_refused.length, 33);
  for (const c of schedules.results_refused) refusedFor(() => m.itemResultRead(session(c.result)), c.why, c.name);
  eq(schedules.answers.length, 22);
  for (const c of schedules.answers) eq(m.itemResultAnswers(str(c.request), session(c.result)), c.answers, c.name);
  eq(schedules.schedule_changed.length, 5);
  for (const c of schedules.schedule_changed) {
    const changed = m.scheduleChangedRead(str(c.message));
    eq(changed.id, c.message.data.id, c.name);
    same(scheduleObject(changed.schedule), c.message.data.schedule, c.name);
  }
  eq(schedules.schedule_changed_refused.length, 7);
  for (const c of schedules.schedule_changed_refused) refusedFor(() => m.scheduleChangedRead(str(c.message)), c.why, c.name);
});

// ------------------------------------------------------ session descriptors
// designs/protocol/fixtures/session/descriptors-v1.json (session-v1 §4): each
// descriptor refused (null), or read with its optional fields as the case
// says (model, models, signIn and lastMessage, session.last_message): a value
// the core doesn't know reads as absent, never a refused descriptor; groupId
// (groups.md §4) in another form than a UUID v4 refuses it.
const descriptors = JSON.parse(readFileSync(join(fixturesDir, "session", "descriptors-v1.json"), "utf8"));
check("session descriptors: each read as the vectors say", () => {
  eq(descriptors.cases.length, 56);
  for (const c of descriptors.cases) {
    let text = c.raw;
    if (text === undefined) {
      const d = { ...descriptors.base, ...c.set };
      for (const k of c.unset || []) delete d[k];
      text = str(d);
    }
    const info = m.sessionDescriptorRead(text);
    if (!c.valid) {
      eq(info == null, true, `${c.name}: refused`);
      continue;
    }
    const last = info.lastMessage == null ? null : {
      message_id: info.lastMessage.messageId,
      role: info.lastMessage.role,
      at: info.lastMessage.at,
      preview: info.lastMessage.preview,
    };
    same({ model: info.model ?? null, models: info.models, sign_in: info.signIn ?? null, last_message: last, group_id: info.groupId ?? null }, c.read, c.name);
  }
});

// ---------------------------------------------------------- files in chat
// designs/protocol/fixtures/session/files-v1.json (session-v1 §6 "Files"):
// the limits, the field each described file breaks (none for one that may be
// sent), and the name each disk name is sent under.
const chatFiles = JSON.parse(readFileSync(join(fixturesDir, "session", "files-v1.json"), "utf8"));
check("files in chat: limits, checks and names as the vectors say", () => {
  const limits = m.chatFileLimits();
  same({ file_bytes: limits.fileBytes, files: limits.files, piece_bytes: limits.pieceBytes }, chatFiles.limits, "limits");
  eq(chatFiles.files.length, 37);
  const described = (f) => ({ fileId: f.file_id, name: f.name, size: f.size, digest: f.digest, mediaType: f.media_type });
  for (const c of chatFiles.files) eq(m.chatFileCheck(described(c.file)) ?? null, c.breaks, c.name);
  eq(chatFiles.names.length, 29);
  for (const c of chatFiles.names) eq(m.chatFileName(c.disk), c.sent, c.name);
  // What Swift and Kotlin can't pass: a size that is no byte count.
  const file = described(chatFiles.files[0].file);
  for (const size of [-1, 1.5, 2 ** 53, "1"]) throwsCode(() => m.chatFileCheck({ ...file, size }), "malformed");
  throwsCode(() => m.chatFileCheck({ ...file, path: "/tmp/x" }), "malformed");
});

// ---------------------------------------------------- questions and plans
// designs/protocol/fixtures/session/approvals-v1.json (session-v1 §6a): each
// approval_request read, or refused with why (null: any reason), and each
// answer against its question.
const cards = JSON.parse(readFileSync(join(fixturesDir, "session", "approvals-v1.json"), "utf8"));
const questionOf = (q) => ({
  header: q.header,
  question: q.question,
  multiSelect: q.multi_select,
  options: q.options.map(({ label, description }) => ({ label, description })),
});
check("approval cards: questions and plans read and refused as the vectors say", () => {
  eq(cards.read.length, 12);
  for (const c of cards.read) {
    const d = c.message.data;
    const want = {
      approvalId: d.approval_id,
      sessionId: d.session_id,
      processGen: d.process_gen,
      tool: d.tool,
      summary: d.summary,
      createdAt: d.created_at,
      alwaysRules: d.always_rules.map((r) => ({ ruleId: r.rule_id, label: r.label, scope: r.scope })),
      questions: d.questions?.map(questionOf) ?? null,
      plan: d.plan ?? null,
    };
    same(m.approvalRequestRead(str(c.message)), want, c.name);
  }
  eq(cards.refused.length, 33);
  for (const c of cards.refused) {
    const read = () => m.approvalRequestRead(str(c.message));
    if (c.why === null) throwsCode(read, "malformed");
    else refusedFor(read, c.why, c.name);
  }
  refusedFor(() => m.approvalRequestRead(str(cards.read[0].message.data)), "not a session message", "its data alone");
});
check("an answer to a question: what keeps it from being sent", () => {
  eq(cards.problems.length, 25);
  for (const c of cards.problems) eq(m.questionAnswerProblem(questionOf(c.question), c.answer), c.problem, c.name);
  throwsCode(() => m.questionAnswerProblem(questionOf(cards.problems[0].question), { options: [-1] }), "malformed");
});

// --------------------------------------------------- the machine's numbers
// designs/protocol/fixtures/session/load-v1.json (session-v1 R9.18): each
// `load` read number by number (null: not known), or refused with why.
const loads = JSON.parse(readFileSync(join(fixturesDir, "session", "load-v1.json"), "utf8"));
check("a host's load: read and refused as the vectors say", () => {
  eq(loads.read.length, 5);
  for (const c of loads.read) {
    const { cpu, cpu_long: cpuLong, memory, disks } = c.message.data;
    same(m.loadRead(str(c.message)), { cpu, cpuLong, memory, disks }, c.name);
  }
  eq(loads.refused.length, 25);
  for (const c of loads.refused) refusedFor(() => m.loadRead(str(c.message)), c.why, c.name);
  refusedFor(() => m.loadRead(str(loads.read[0].message.data)), "not a session message", "its data alone");
  throwsCode(() => m.loadRead("not json"), "not_strict_json");
});

// --------------------------------------------------------------- identity
// designs/protocol/fixtures/session/identity-v1.json (designs/atem-identity.md,
// owner decision 2026-12-16): each atem_id's verdict (ASCII only) and each
// display name's check (any script; NFC, trimmed, 1-64 scalar values, no
// control, format, separator or private-use character, but ZWJ, ZWNJ and the
// tag characters where they belong).
const identity = JSON.parse(readFileSync(join(fixturesDir, "session", "identity-v1.json"), "utf8"));
check("identity: atem_id and display_name as the vectors say", () => {
  eq(identity.atem_id.length, 18);
  for (const c of identity.atem_id) eq(m.atemIdOk(c.id), c.valid, c.name);
  eq(identity.display_name.length, 78);
  for (const c of identity.display_name) {
    const r = m.displayNameCheck(c.input);
    eq(r.displayName ?? null, c.display_name ?? null, `${c.name}: name`);
    eq(r.refused ?? null, c.refused ?? null, `${c.name}: refusal`);
    eq(r.at ?? null, c.at ?? null, `${c.name}: character`);
    eq((r.reason ?? null) !== null, (r.refused ?? null) !== null, `${c.name}: reason`);
    eq(r.displayName === c.input, c.wire, `${c.name}: as it travels`);
  }
});

// ------------------------------------------------------ account Credentials
// designs/protocol/fixtures/credentials/credentials-v1.json (designs/
// credentials.md; e2e-encryption "Test vectors (build step 5)"), with
// credentials/device-list-v1.json, its inputs.device_list signed: the four
// scopes and the references, a sealed value of each kind, the list of names,
// the agent tools and the MCP servers, the c1. seals, the four statements
// built and verified against that log, the grants' seals, every refusal (class and reason), the cap, the
// whole reads, the floor, the base-URL and key rules, a manager's
// CredStatementRequest and signer, a whole commit through CredCommit (byte
// for byte, and which confirmation it asks), a commit's keys granted to
// hosts, and who holds which key. Counters, versions and dirCounter are
// bigints.
const cred = JSON.parse(readFileSync(join(fixturesDir, "credentials", "credentials-v1.json"), "utf8"));
const credList = JSON.parse(readFileSync(join(fixturesDir, "credentials", "device-list-v1.json"), "utf8"));
const credLog = () =>
  m.MembershipLog.verify(credList.account_id, credList.genesis_hash, credList.entries.map(str), {
    wallMs: credList.now.wall_ms,
    monoMs: credList.now.mono_ms,
    bootId: credList.now.boot_id,
  });
const credIndex = unhex(cred.inputs.index_key);
const credAccount = cred.inputs.account;
const credSigner = cred.inputs.signer;
const credDevice = { deviceId: cred.inputs.device_id, devicePub: unhex(cred.derived.device_pub) };
const credScope = (scope) => cred.derived[`scope_hmac_${scope}`];
const credSigned = (v) => ({ statement: unhex(v.statement), signature: unhex(v.signature) });
const credFloor = (f) => ({ counter: BigInt(f.counter), hash: f.hash });
const credFloorEq = (a, b, what) => eq({ counter: String(a.counter), hash: a.hash ?? null }, { counter: String(b.counter), hash: b.hash ?? null }, what);
function credRefusal(f) {
  try {
    f();
  } catch (e) {
    if (e.kind !== "credential") throw new Error(`not a credential refusal: ${e.kind}/${e.code}/${e.detail}`);
    return [e.code, e.detail];
  }
  throw new Error("expected a credential refusal");
}
// The vectors' shapes as the records an app passes: a scope `{scope, id?}`,
// a content `{kind, …}`, a names list, a key `{kid, key}`.
const credGlobal = { kind: "global", id: null };
const credScopeOf = (j) => ({ kind: j.scope, id: j.id ?? null });
const credScopesOf = (a) => a.map(credScopeOf);
const credScopeNamed = (kind) =>
  ({ kind, id: { global: null, host: cred.inputs.host_id, group: cred.inputs.group_id, repo: cred.inputs.repo_key }[kind] });
const credListOf = (j) => ({
  entries: j.entries.map((e) => ({ reference: e.ref, service: e.service ?? null, description: e.description, scopes: credScopesOf(e.scopes) })),
  defaults: j.defaults.map((d) => ({ service: d.service, reference: d.ref, groupId: d.group_id ?? null })),
});
const credToolsOf = (j) => {
  const entry = (e) =>
    ({ id: e.id, on: e.on, scopes: credScopesOf(e.scopes), name: e.name ?? null, command: e.command ?? null, text: e.text ?? null });
  return { tools: j.tools.map(entry), rules: j.rules.map(entry) };
};
const credFieldsOf = (o) => Object.keys(o).sort().map((name) => ({ name, value: o[name] }));
const credContentOf = (j) => {
  const sessions = j.sessions ?? [];
  if (j.kind === "value") return { type: "value", value: j.value, sessions };
  if (j.kind === "connection") return { type: "connection", publicFields: credFieldsOf(j.public), secretFields: credFieldsOf(j.secret), sessions };
  if (j.kind === "names") return { type: "names", list: credListOf(j) };
  if (j.kind === "tools") return { type: "tools", tools: credToolsOf(j) };
  throw new Error(`no such kind: ${j.kind}`);
};
const credKeyOf = (j) => ({ kid: j.kid, key: unhex(j.key) });
const credStartFloor = () => ({ counter: 0n, hash: null });
// The binding a sealed row of the vectors is under.
const credRowBinding = (r) => {
  const scopeHmac = m.credScopeHmac(credIndex, credScopeOf(r.scope));
  const nameHmac = m.credNameHmac(credIndex, scopeHmac, r.ref);
  eq(nameHmac, r.name_hmac, r.ref);
  return { account: credAccount, scopeHmac, kid: r.kid, nameHmac, version: r.version };
};
// The device list's keys: the software store's P-256 is RFC 6979.
const credStore = () => {
  const store = new m.SoftwareKeyStore();
  for (const mem of cred.inputs.device_list) {
    if (mem.alg === "p256") store.insertP256(mem.device_id, unhex(mem.secret));
    else store.insertEd25519(mem.device_id, unhex(mem.secret));
  }
  return store;
};
check("credentials: derivations, remotes and names", () => {
  for (const kind of ["global", "host", "group", "repo"]) eq(m.credScopeHmac(credIndex, credScopeNamed(kind)), credScope(kind), kind);
  const repo = (id) => ({ kind: "repo", id });
  for (const c of cred.remotes.same_scope) {
    eq(m.repoKeyOfRemote(c.remote), c.repo_key, c.remote);
    eq(m.credScopeHmac(credIndex, repo(c.repo_key)), c.scope_hmac, c.remote);
  }
  eq(credRefusal(() => m.credScopeHmac(credIndex, repo(cred.remotes.label_is_never_hashed.label)))[0], "malformed");
  for (const k of cred.remotes.no_scope) {
    eq(credRefusal(() => m.credScopeHmac(credIndex, repo(k)))[0], "malformed", k);
    // A `local:` key is no repo: the lookup has no repo scope.
    eq(m.credReadOrder(k, null, null), [credGlobal], k);
  }
  for (const n of cred.names.valid) eq(m.credNameValid(n), true, n);
  for (const n of cred.names.invalid) eq(m.credNameValid(n), false, n);
  eq(cred.names.same_hmac.scope, "repo");
  for (const sp of cred.names.same_hmac.spellings) eq(m.credNameHmac(credIndex, credScope("repo"), sp), cred.names.same_hmac.name_hmac);
  const per = cred.names.per_scope;
  for (const scope of ["global", "repo"]) eq(m.credNameHmac(credIndex, credScope(scope), per.name), per[scope], scope);
  for (const [service, valid] of [["Agora", true], ["Fish Audio", true], ["", false], [" Agora", false], ["Agora:", false]]) {
    eq(m.credServiceValid(service), valid, service);
  }
});
check("credentials: the four scopes, the lookup's order and the references", () => {
  // A scope takes its own id. The two kinds a typed binding can't write
  // are refused here by the binding's own reader of the scope.
  eq(cred.scopes.invalid.length, 21);
  let typed = 0;
  for (const c of cred.scopes.invalid) {
    if (["global", "host", "group", "repo"].includes(c.scope)) typed++;
    eq(credRefusal(() => m.credScopeHmac(credIndex, credScopeOf(c)))[0], "malformed", str(c));
  }
  eq(typed, 19);
  eq(cred.scopes.order.length, 6);
  for (const c of cred.scopes.order) eq(m.credReadOrder(c.repo ?? null, c.group ?? null, c.host ?? null), credScopesOf(c.order), str(c));
  eq(credRefusal(() => m.credReadOrder(null, "not-a-uuid", null))[0], "malformed");
  const repo = credScope("repo");
  const r = cred.references;
  eq(r.valid.length, 18);
  for (const c of r.valid) {
    eq(m.credReference(c.ref), { kind: c.kind, service: c.service ?? null, key: c.lower }, c.ref);
    eq(m.credNameHmac(credIndex, repo, c.ref), c.name_hmac, c.ref);
  }
  eq(r.invalid.length, 21);
  for (const c of r.invalid) {
    eq(credRefusal(() => m.credReference(c.ref)), ["malformed", c.reason], str(c));
    eq(credRefusal(() => m.credNameHmac(credIndex, repo, c.ref)), ["malformed", c.reason], str(c));
  }
  for (const sp of r.same_hmac.spellings) eq(m.credNameHmac(credIndex, repo, sp), r.same_hmac.name_hmac, sp);
  r.not_the_same.refs.forEach((ref, i) => eq(m.credNameHmac(credIndex, repo, ref), r.not_the_same.name_hmacs[i], ref));
});
check("credentials: a sealed value of each kind, written and read strictly", () => {
  const sv = cred.sealed_values;
  eq(sv.valid.length, 15);
  for (const c of sv.valid) {
    const content = credContentOf(c.content);
    eq(m.credContentJson(c.ref, credScopeOf(c.scope), content), c.json, c.ref);
    eq(m.credContentParse(c.json), content, c.json);
  }
  eq(sv.reads_as.length, 5);
  for (const c of sv.reads_as) eq(m.credContentParse(c.json), credContentOf(c.content), c.json);
  eq(sv.invalid.length, 56);
  for (const c of sv.invalid) eq(credRefusal(() => m.credContentParse(c.json)), ["malformed", c.reason], c.json);
  eq(sv.refused_for.length, 19);
  for (const c of sv.refused_for) {
    const content = m.credContentParse(c.json);
    eq(credRefusal(() => m.credContentJson(c.ref, credScopeOf(c.scope), content)), ["malformed", c.reason], c.json);
  }
  // The bound is on the JSON as written.
  const value = (bytes) => ({ type: "value", value: "x".repeat(bytes), sessions: [] });
  eq(m.credContentJson("NAME", credGlobal, value(sv.bound.value_bytes_that_fit)).length, sv.bound.bytes);
  eq(credRefusal(() => m.credContentJson("NAME", credGlobal, value(sv.bound.value_bytes_that_fit + 1))),
    ["malformed", "a sealed value is at most 65,536 bytes"]);
});
check("credentials: the list of names", () => {
  const nl = cred.names_list;
  const listJson = (content) => m.credContentJson("atem.names", credGlobal, content);
  eq(nl.valid.length, 3);
  for (const c of nl.valid) {
    const content = credContentOf(c.content);
    eq(listJson(content), c.json);
    eq(m.credContentParse(c.json), content);
  }
  eq(nl.invalid.length, 48);
  for (const c of nl.invalid) eq(credRefusal(() => m.credContentParse(c.json)), ["malformed", c.reason], c.json);
  // The counts' bounds.
  eq(nl.bounds.length, 4);
  for (const c of nl.bounds) {
    const entry = (reference) => ({ reference, service: null, description: "", scopes: [credGlobal] });
    const list = c.what === "entries"
      ? { entries: Array.from({ length: c.count }, (_, i) => entry(`N${String(i).padStart(4, "0")}`)), defaults: [] }
      : { entries: [entry("Agora:dev")],
          defaults: Array.from({ length: c.count }, (_, i) => ({ service: "Agora", reference: "Agora:dev",
            groupId: `${i.toString(16).padStart(8, "0")}-0000-4000-8000-000000000000` })) };
    if (c.reason == null) {
      const text = utf8(listJson({ type: "names", list }));
      eq(text.length, c.bytes, `${c.what} ${c.count}`);
      eq(m.credStatementHash(text), c.sha256, `${c.what} ${c.count}`);
    } else {
      eq(credRefusal(() => m.credNamesHasName(list, "N0000")), ["malformed", c.reason], `${c.what} ${c.count}`);
    }
  }
  // What a service alone means, and which word is a named value.
  const lookup = nl.lookup;
  const list = m.credContentParse(lookup.json).list;
  eq(lookup.service_alone.length, 9);
  for (const c of lookup.service_alone) {
    eq(m.credNamesServiceAlone(list, c.service, c.group_id ?? null),
      { groupDefault: c.group_default ?? null, defaultEverywhere: c.default ?? null, credentials: c.credentials, only: c.only ?? null }, str(c));
  }
  eq(lookup.has_name.length, 9);
  for (const c of lookup.has_name) eq(m.credNamesHasName(list, c.word), c.named_value, c.word);
  // An entry is found by its reference in a scope it lists, and in no other.
  for (const e of list.entries) for (const scope of e.scopes) eq(m.credNamesEntry(list, e.reference, scope), e, e.reference);
  eq(m.credNamesEntry(list, list.entries[0].reference, { kind: "host", id: "host-elsewhere" }), null);
});
check("credentials: the agent tools", () => {
  const at = cred.agent_tools;
  eq(m.credToolsBuiltIn(), at.built_in);
  const read = (json) => m.credContentParse(json).tools;
  eq(at.rows.length, 5);
  for (const c of at.rows) {
    const row = read(c.json);
    const effective = c.effective.map((e) => ({
      id: e.id, kind: e.kind, builtIn: e.built_in, textChanged: e.text_changed, on: e.on,
      scopes: credScopesOf(e.scopes), name: e.name, command: e.command, text: e.text,
    }));
    eq(m.credToolsEffective(row), effective, c.json);
    eq(m.credToolsTotal(row), c.bytes, c.json);
    eq(m.credToolsCheck(row), null, c.json);
    if (row.tools.length + row.rules.length === 0) {
      // No row says the same as an empty one.
      eq(m.credToolsEffective(null), effective);
      eq(m.credToolsTotal(undefined), c.bytes);
    }
  }
  eq(at.refused.length, 33);
  for (const c of at.refused) {
    const row = credToolsOf(JSON.parse(c.json));
    eq(m.credToolsCheck(row), { code: c.code, kind: c.kind, index: c.index }, c.name);
    for (const f of [() => read(c.json), () => m.credToolsEffective(row), () => m.credToolsTotal(row)]) {
      eq(credRefusal(f), ["malformed", c.reason], c.name);
    }
  }
  // A scope only a record can hold is the entry's `scopes`.
  const row = read(at.rows[0].json);
  row.tools[0].scopes[0].id = "dev-1";
  eq(m.credToolsCheck(row), { code: "scopes", kind: "tool", index: 0 });
  // Over the limit a row is read, but not saved.
  eq(at.limit.rows.length, 2);
  for (const c of at.limit.rows) {
    eq(m.credToolsTotal(read(c.json)), c.bytes);
    eq(m.credToolsCheck(read(c.json)), c.code ? { code: c.code, kind: null, index: null } : null, String(c.bytes));
  }
  eq(at.invalid.length, 14);
  for (const c of at.invalid) eq(credRefusal(() => read(c.json)), ["malformed", c.reason], c.json);
});
check("credentials: MCP servers, and the settings pasted for one", () => {
  const ms = cred.mcp_servers;
  for (const c of ms.agent_names) eq(m.credMcpAgentName(c.name), c.agent_name, c.name);
  eq(ms.valid.length, 9);
  for (const c of ms.valid) eq(m.credMcpCheck("work", credFieldsOf(c.public), credFieldsOf(c.secret)), null, str(c));
  eq(ms.refused.length, 54);
  for (const c of ms.refused) {
    eq(m.credMcpCheck(c.name, credFieldsOf(c.public), credFieldsOf(c.secret)), { code: c.code, member: c.member, name: null }, str(c));
  }
  eq(ms.addresses.length, 12);
  for (const c of ms.addresses) {
    const refusal = c.code ? { code: c.code, member: c.member, name: null } : null;
    eq(m.credMcpSplitAddress(c.address), { url: c.url ?? null, query: c.query ?? null, refusal }, c.address);
  }
  eq(ms.pasted.length, 24);
  const byName = (fields) => [...fields].sort((a, b) => (a.name < b.name ? -1 : 1));
  for (const c of ms.pasted) {
    const got = m.credMcpReadPasted(c.text);
    eq(got.refusal, c.code ? { code: c.code, member: null, name: null } : null, c.text);
    eq(got.servers.map((x) => ({ ...x, publicFields: byName(x.publicFields), secretFields: byName(x.secretFields) })),
      (c.servers ?? []).map((x) => ({
        name: x.name, nameRefusal: x.name_code ?? null,
        publicFields: credFieldsOf(x.public ?? {}), secretFields: credFieldsOf(x.secret ?? {}),
        refusal: x.code ? { code: x.code, member: x.member, name: x.in_member } : null,
      })), c.text);
  }
  const size = m.credMcpReadPasted(`{"a":{"command":"${"x".repeat(65536)}"}}`);
  eq(size, { servers: [], refusal: { code: "size", member: null, name: null } });
  // An argument of another shape is named with what it takes, and what was
  // given is never repeated: it may hold a secret.
  const fields = "[{name, value}]";
  const global = { kind: "global" };
  const connection = { type: "connection", publicFields: [], secretFields: [], sessions: [] };
  for (const [call, argument, takes] of [
    [() => m.credMcpCheck("x", [], { headers: "SECRETKEY" }), "secretFields", fields],
    [() => m.credMcpCheck("x", "SECRETKEY", []), "publicFields", fields],
    [() => m.credMcpCheck("x", [], [{ name: "env", value: ["SECRETKEY"] }]), "secretFields", fields],
    [() => m.credContentJson("KEY", global, "SECRETKEY"), "content", "publicFields"],
    [() => m.credContentJson("KEY", global, { type: "SECRETKEY" }), "content", "publicFields"],
    [() => m.credContentJson("Agora:x", global, { ...connection, secretFields: "SECRETKEY" }), "content", "secretFields"],
    [() => m.credContentJson("KEY", { kind: "SECRETKEY" }, { type: "value", value: "v", sessions: [] }), "scope", "{kind, id}"],
  ]) {
    let error;
    try {
      call();
    } catch (e) {
      error = e;
    }
    eq([error?.kind, error?.code], ["credential", "malformed"], argument);
    if (!error.detail.startsWith(`${argument}: expected `) || !error.detail.includes(takes)) throw new Error(error.detail);
    if ([error.message, error.detail, String(error.stack)].some((text) => text.includes("SECRETKEY"))) {
      throw new Error(`${argument}: repeats what was given`);
    }
  }
});
check("credentials: rows, c1. texts and their statements", () => {
  const log = credLog();
  for (const r of cred.rows) {
    const sk = cred.inputs.scope_keys[r.scope];
    const binding = { account: credAccount, scopeHmac: credScope(r.scope), kid: sk.kid, nameHmac: r.name_hmac, version: r.version };
    const key = unhex(sk.key);
    const scope = credScopeNamed(r.scope);
    // The row's value is the sealed JSON of a named value.
    const content = { type: "value", value: r.value, sessions: [] };
    eq(m.credContentJson(r.name, scope, content), r.sealed);
    eq(hex(m.credAssociatedData("value", binding)), r.value_aad);
    eq(hex(m.credAssociatedData("display_name", binding)), r.name_aad);
    eq(m.credSealValueWithNonce(key, binding, r.name, scope, content, unhex(r.value_nonce)), r.value_c1);
    eq(m.credSealNameWithNonce(key, binding, r.name, unhex(r.name_nonce)), r.name_c1);
    eq(m.credCtHash(r.value_c1), r.ct_hash);
    eq(m.credCtHash(r.name_c1), r.name_ct_hash);
    eq(m.credOpenValue(key, binding, r.name, scope, r.value_c1), content);
    eq(m.credOpenName(key, binding, r.name_c1), r.name);
    eq(credRefusal(() => m.credOpenName(key, binding, r.value_c1))[0], "mismatch");
    eq(m.credOpenValue(key, binding, r.name, scope, m.credSealValue(key, binding, r.name, scope, content)), content);
    eq(m.credOpenName(key, binding, m.credSealName(key, binding, r.name)), r.name);
    const row = {
      type: "row",
      row: { account: credAccount, signer: credSigner, scopeHmac: credScope(r.scope), kid: sk.kid, nameHmac: r.name_hmac,
        version: r.version, ctHash: r.ct_hash, nameCtHash: r.name_ct_hash },
    };
    const bytes = m.credStatementEncode(row);
    eq(hex(bytes), r.statement);
    const parsed = m.credStatementParse("row", bytes);
    eq(typeof parsed.row.version, "bigint", "a version is a bigint");
    eq(String(parsed.row.version), String(r.version));
    eq(parsed.row.nameHmac, r.name_hmac);
    const verified = m.verifyCredStatement(log, "row", bytes, unhex(r.signature), null, r.value_c1);
    eq(verified.row.ctHash, r.ct_hash);
  }
  // A connection, one for a session, the list of names and the agent tools.
  eq(cred.sealed_values.rows.length, 4);
  for (const r of cred.sealed_values.rows) {
    const key = unhex(r.key);
    const scope = credScopeOf(r.scope);
    const binding = credRowBinding(r);
    const content = credContentOf(r.content);
    eq(m.credSealValueWithNonce(key, binding, r.ref, scope, content, unhex(r.value_nonce)), r.value_c1, r.ref);
    eq(m.credSealNameWithNonce(key, binding, r.ref, unhex(r.name_nonce)), r.name_c1, r.ref);
    eq(m.credOpenValue(key, binding, r.ref, scope, r.value_c1), content, r.ref);
    eq(m.credOpenName(key, binding, r.name_c1), r.ref);
  }
  // A row whose value isn't a sealed value's JSON: an integrity failure.
  const bare = cred.sealed_values.not_sealed_json;
  eq(credRefusal(() => m.credOpenValue(unhex(bare.key), credRowBinding(bare), bare.ref, credScopeOf(bare.scope), bare.value_c1)),
    [bare.class, bare.reason]);
  eq(m.credRefusalExit(bare.class), 6);
});
check("credentials: manifests, the directory and grants", () => {
  const log = credLog();
  for (const mf of cred.manifests) {
    const bytes = m.credStatementEncode({
      type: "manifest",
      manifest: { account: credAccount, signer: credSigner, scopeHmac: credScope(mf.scope), kid: mf.kid, counter: mf.counter,
        entries: [...mf.entries].reverse().map((e) => ({ nameHmac: e.name_hmac, version: e.version, ctHash: e.ct_hash })) },
    });
    eq(hex(bytes), mf.statement);
    eq(m.credStatementHash(bytes), mf.manifest_hash);
    m.verifyCredStatement(log, "manifest", bytes, unhex(mf.signature), null, null);
  }
  const d = cred.directory;
  const dbytes = m.credStatementEncode({
    type: "directory",
    directory: { account: credAccount, signer: credSigner, counter: BigInt(d.counter), indexKid: d.index_kid,
      entries: [...d.entries].reverse().map((e) => ({ scopeHmac: e.scope_hmac, manifestCounter: e.manifest_counter,
        manifestHash: e.manifest_hash, kid: e.kid })) },
  });
  eq(hex(dbytes), d.statement);
  m.verifyCredStatement(log, "directory", dbytes, unhex(d.signature), null, null);
  for (const g of cred.grants) {
    const scope = g.scope_hmac === "" ? null : g.scope_hmac;
    eq(hex(m.credGrantInfo(credAccount, g.type, credDevice, g.kid, scope)), g.info);
    const sealed = m.credSealGrantWithIkm(credAccount, g.type, credDevice, g.kid, scope, unhex(g.key), unhex(g.ikm_e));
    eq(hex(sealed.encappedKey), g.encapped_key);
    eq(hex(sealed.ciphertext), g.ciphertext);
    eq(sealed.sealedHash, g.sealed_hash);
    const bytes = m.credStatementEncode({
      type: "grant",
      grant: { account: credAccount, signer: credSigner, grantType: g.type, deviceId: credDevice.deviceId, devicePub: credDevice.devicePub,
        kid: g.kid, scopeHmac: scope, dirCounter: g.dir_counter, sealedHash: sealed.sealedHash },
    });
    eq(hex(bytes), g.statement);
    const v = m.verifyCredStatement(log, "grant", bytes, unhex(g.signature), credDevice, null);
    eq(v.grant.kid, g.kid);
    eq(String(v.grant.dirCounter), String(g.dir_counter));
    eq(hex(v.grant.devicePub), cred.derived.device_pub);
  }
});
check("credentials: every refusal, its class and reason in the order, and the cap", () => {
  const log = credLog();
  eq(cred.refusals.length, 44);
  for (const c of cred.refusals) {
    const [code, detail] = credRefusal(() =>
      m.verifyCredStatement(log, c.kind, unhex(c.statement), unhex(c.signature), credDevice, c.context ? c.context.value_c1 : null));
    eq(code, c.expect.class, c.name);
    eq(detail, c.expect.reason, c.name);
    if (c.expect.exit !== undefined) eq(m.credRefusalExit(code), c.expect.exit, c.name);
  }
  for (const c of cred.at_cap) m.verifyCredStatement(log, c.kind, unhex(c.statement), unhex(c.signature), credDevice, null);
  // A frozen (forked) list verifies and signs nothing (list_frozen, exit 5).
  const row = cred.rows[2];
  const frozen = credLog();
  frozen.extend([str(credList.fork)], { wallMs: credList.now.wall_ms, monoMs: credList.now.mono_ms, bootId: credList.now.boot_id });
  eq(frozen.frozen() != null, true, "the fork freezes the list");
  eq(credRefusal(() => m.verifyCredStatement(frozen, "row", unhex(row.statement), unhex(row.signature), null, null))[0], "list_frozen");
  eq(m.credRefusalExit("list_frozen"), 5);
  eq(credRefusal(() => new m.CredStatementRequest(frozen, "row", unhex(row.statement), "mgr-1", "mgr-1"))[0], "list_frozen");
  // A host, a removed host and the recovery key are never signers.
  const fields = m.credStatementParse("row", unhex(row.statement)).row;
  for (const signer of ["dev-1", "host-old", "recovery"]) {
    const bytes = m.credStatementEncode({ type: "row", row: { ...fields, signer } });
    eq(credRefusal(() => m.verifyCredStatement(log, "row", bytes, new Uint8Array(64), null, null))[0], "signer_not_manager", signer);
  }
  // A grant is verified for this host's device; the Station's any-device check apart.
  const g = cred.grants[1];
  eq(credRefusal(() => m.verifyCredStatement(log, "grant", unhex(g.statement), unhex(g.signature), null, null))[0], "mismatch");
  eq(m.verifyCredGrantAnyDevice(log, unhex(g.statement), unhex(g.signature)).kid, g.kid);
});
check("credentials: whole reads and the floor", () => {
  const log = credLog();
  const grants = cred.grants.map(credSigned);
  eq(cred.reads.length, 15);
  for (const c of cred.reads) {
    const o = m.credCheckRead(log, {
      device: credDevice, floor: credFloor(c.floor), grants: c.grant_refs.map((i) => grants[i]), directory: credSigned(c.directory),
      refetch: c.refetch ? credSigned(c.refetch) : null, scopeHmac: c.scope_hmac, nameHmac: c.name_hmac,
      manifest: credSigned(c.manifest), row: credSigned(c.row), valueC1: c.value_c1, nameC1: c.name_c1,
    });
    eq(o.exit, c.expect.exit, c.case);
    eq(o.code ?? null, c.expect.class ?? null, c.case);
    eq(o.reason ?? null, c.expect.reason ?? null, c.case);
    credFloorEq(o.floor, c.expect.floor_after, c.case);
  }
  let floor = credFloor(cred.floor.start);
  for (const step of cred.floor.steps) {
    if (step.grant_dir_counter !== undefined) {
      floor = m.credFloorAfterGrant(floor, BigInt(step.grant_dir_counter));
    } else if (step.accepted) {
      floor = m.credFloorAcceptDirectory(floor, BigInt(step.directory_counter), step.directory_hash);
    } else {
      eq(credRefusal(() => m.credFloorAcceptDirectory(floor, BigInt(step.directory_counter), step.directory_hash)), ["mismatch", step.refused]);
    }
    credFloorEq(floor, step.floor_after);
  }
});
check("credentials: the base-URL and key rules", () => {
  let checked = 0;
  for (const c of cred.resolve_anthropic) {
    const e = c.expect;
    if (!e.scope) continue;
    const entries = c.scopes[e.scope].entries;
    const get = (n) => Object.entries(entries).find(([k]) => k.toLowerCase() === n.toLowerCase())?.[1];
    const key = get("ANTHROPIC_API_KEY") ?? get("ANTHROPIC_AUTH_TOKEN");
    if (e.detail === "base_url_invalid") {
      eq(m.credBaseUrlValid(get("ANTHROPIC_BASE_URL")), false, c.case);
      checked++;
    } else if (e.detail === "key_invalid") {
      eq(m.credKeyValid(key), false, c.case);
      checked++;
    } else if (e.upstream !== undefined) {
      eq(m.credKeyValid(key), true, c.case);
      const url = get("ANTHROPIC_BASE_URL");
      eq(url === undefined ? e.upstream === m.credDefaultUpstream() : m.credBaseUrlValid(url), true, c.case);
      checked++;
    }
  }
  eq(checked, 29);
  // Codex's (resolve_openai): OPENAI_API_KEY and OPENAI_BASE_URL under the
  // same rules, the default base URL with its /v1.
  checked = 0;
  for (const c of cred.resolve_openai) {
    const e = c.expect;
    if (!e.scope) continue;
    const entries = c.scopes[e.scope].entries;
    const get = (n) => Object.entries(entries).find(([k]) => k.toLowerCase() === n.toLowerCase())?.[1];
    const key = get("OPENAI_API_KEY");
    if (e.detail === "base_url_invalid") {
      eq(m.credBaseUrlValid(get("OPENAI_BASE_URL")), false, c.case);
      checked++;
    } else if (e.detail === "key_invalid") {
      eq(m.credKeyValid(key), false, c.case);
      checked++;
    } else if (e.upstream !== undefined) {
      eq(m.credKeyValid(key), true, c.case);
      const url = get("OPENAI_BASE_URL");
      eq(url === undefined ? e.upstream === m.credDefaultOpenaiBaseUrl() : m.credBaseUrlValid(url), true, c.case);
      checked++;
    }
  }
  eq(checked, 11);
  eq(m.credDefaultOpenaiBaseUrl(), "https://api.openai.com/v1");
});
check("credentials: a manager's request and signer (a fresh confirmation)", () => {
  const log = credLog();
  const store = credStore();
  for (const [kind, v] of [["row", cred.rows[2]], ["manifest", cred.manifests[1]], ["directory", cred.directory], ["grant", cred.grants[0]]]) {
    const statement = unhex(v.statement);
    const request = new m.CredStatementRequest(log, kind, statement, "mgr-1", "mgr-1");
    const sr = request.signRequest();
    eq(sr.purpose, "credentials", "purpose");
    eq(sr.freshConfirmation, true, "a fresh confirmation");
    eq(sr.bodyJson ?? null, null, "no body");
    eq(hex(sr.input), v.statement, "the statement is the input");
    eq(hex(request.statementBytes()), v.statement);
    eq(request.statement().type, kind);
    eq(hex(request.finish(unhex(v.signature))), v.signature, "the vector's signature");
    // The software store's P-256 is RFC 6979: the vector's signature.
    eq(hex(m.signCredStatement(store, log, kind, statement, "mgr-1", "mgr-1")), v.signature);
    eq(credRefusal(() => m.signCredStatement(store, log, kind, statement, "mgr-1", "viewer-1"))[0], "bad_signature");
  }
  eq(credRefusal(() => new m.CredStatementRequest(log, "row", unhex(cred.rows[2].statement), "mgr-ed", "mgr-ed"))[0], "signer_mismatch");
  for (const c of cred.refusals) {
    if (!c.name.startsWith("row signed by ") || !c.expect.class.startsWith("signer_")) continue;
    const signer = c.name.slice("row signed by ".length).split(",")[0];
    eq(credRefusal(() => new m.CredStatementRequest(log, "row", unhex(c.statement), signer, signer))[0], c.expect.class, c.name);
  }
  eq(String(m.credTakeoverCounter(7n)), String(7n + (1n << 32n)));
  eq(credRefusal(() => m.credCheckCounter(7n, 7n))[0], "counter_refused");
});

// A commit case's input (the directory and each scope's state as the Station
// gave them, the app's floor at its start) and its changes.
const credCommitInput = (c) => ({
  signer: c.signer,
  index: credKeyOf(cred.commits.index),
  floor: credStartFloor(),
  directory: c.directory ? credSigned(c.directory) : null,
  scopes: c.scopes.map((s) => ({
    scope: credScopeOf(s.scope),
    key: credKeyOf(s),
    manifest: credSigned(s.manifest),
    rows: s.rows.map((r) => ({ row: credSigned(r), valueC1: r.value_c1, nameC1: r.name_c1 })),
  })),
});
const credChangeOf = (j) => {
  const scope = j.scope ? credScopeOf(j.scope) : null;
  switch (j.change) {
    case "put": return { type: "put", scope, reference: j.ref, content: credContentOf(j.content) };
    case "delete": return { type: "delete", scope, reference: j.ref };
    case "add_scope": return { type: "add_scope", scope, key: credKeyOf(j) };
    case "delete_scope": return { type: "delete_scope", scope };
    case "new_key": return { type: "new_key", scope, key: credKeyOf(j) };
    case "new_index_key": return { type: "new_index_key", key: credKeyOf(j) };
    case "names": return { type: "names", list: credListOf(j.content) };
    case "tools": return { type: "tools", tools: credToolsOf(j.content) };
    case "remove_sessions": return { type: "remove_sessions", scope, reference: j.ref, sessions: j.sessions };
    default: throw new Error(`no such change: ${j.change}`);
  }
};
const credChangesOf = (c) => c.changes.map(credChangeOf);
const credKeyToGrantOf = (j) =>
  ({ grantType: j.type, scope: j.scope ? credScopeOf(j.scope) : null, scopeHmac: j.scope_hmac ?? null, kid: j.kid, dirCounter: BigInt(j.dir_counter) });
const credGrantStr = (g) => ({ ...g, dirCounter: String(g.dirCounter) });
check("credentials: a commit, byte for byte, says which confirmation it asks", () => {
  const log = credLog();
  const store = credStore();
  eq(cred.commits.cases.length, 37);
  const routine = [];
  for (const c of cred.commits.cases) {
    const e = c.expect;
    const nonces = c.nonces.map(unhex);
    const commit = m.CredCommit.withNonces(log, credCommitInput(c), credChangesOf(c), "mgr-1", nonces);
    eq(commit.confirmation(), e.confirmation, c.name);
    if (commit.confirmation() === "routine") routine.push(c.name);
    const rows = commit.rows();
    eq(rows.length, e.rows.length, c.name);
    rows.forEach((row, i) => {
      const x = e.rows[i];
      eq(row.scope, credScopeOf(x.scope), c.name);
      eq([row.scopeHmac, row.nameHmac, row.valueC1, row.nameC1, hex(row.statement)],
        [x.scope_hmac, x.name_hmac, x.value_c1, x.name_c1, x.statement], c.name);
      eq(String(m.credStatementParse("row", row.statement).row.version), String(x.version), c.name);
    });
    eq(commit.deletedRows(), e.deleted_rows.map((d) => ({ scopeHmac: d.scope_hmac, nameHmac: d.name_hmac })), c.name);
    eq(commit.manifests().map(hex), e.manifests.map((x) => x.statement), c.name);
    eq(commit.deletedScopes(), e.deleted_scopes, c.name);
    eq(hex(commit.directory()), e.directory.statement, c.name);
    eq(commit.grants().map(credGrantStr), e.grants.map((g) => credGrantStr(credKeyToGrantOf(g))), c.name);
    eq(commit.size(), e.size, c.name);
    // What the signer's key is asked: one request per statement, in the
    // commit's order, its purpose the commit's confirmation.
    const signed = [...e.rows, ...e.manifests, e.directory];
    eq(commit.statements().map(hex), signed.map((x) => x.statement), c.name);
    const requests = commit.signRequests();
    eq(requests.length, signed.length, c.name);
    requests.forEach((sr, i) => {
      eq(sr.purpose, e.confirmation === "routine" ? "credentials_routine" : "credentials", c.name);
      eq(sr.freshConfirmation, e.confirmation === "fresh", c.name);
      eq(sr.keyId, "mgr-1");
      eq(sr.bodyJson ?? null, null, "no body");
      eq(hex(sr.input), signed[i].statement, c.name);
    });
    // RFC 6979: the vectors' signatures, through finish and through the
    // signer; a signature of another statement, or another number of them,
    // is refused.
    const signatures = signed.map((x) => unhex(x.signature));
    eq(commit.finish(signatures).map((x) => [hex(x.statement), hex(x.signature)]), signed.map((x) => [x.statement, x.signature]), c.name);
    eq(m.signCredCommit(store, commit).map((x) => hex(x.signature)), signed.map((x) => x.signature), c.name);
    eq(credRefusal(() => commit.finish(signatures.slice(1))), ["malformed", "a commit takes one signature for each of its statements"], c.name);
    eq(credRefusal(() => commit.finish([...signatures.slice(1), signatures[0]]))[0], "bad_signature", c.name);
    // Two nonces for every row it seals.
    eq(credRefusal(() => m.CredCommit.withNonces(log, credCommitInput(c), credChangesOf(c), "mgr-1", [...nonces, new Uint8Array(24)])),
      ["malformed", "a commit takes two nonces for every row it seals"], c.name);
    // With nonces of its own: the same confirmation, other seals, and a
    // reader takes it (the directory above the one before, each manifest
    // its pin, each row its manifest's entry).
    const fresh = new m.CredCommit(log, credCommitInput(c), credChangesOf(c), "mgr-1");
    eq(fresh.confirmation(), e.confirmation, c.name);
    const freshRows = fresh.rows();
    freshRows.forEach((row, i) => eq(row.valueC1 !== e.rows[i].value_c1, true, c.name));
    const all = m.signCredCommit(store, fresh);
    const floor = c.directory ? m.credCheckDirectory(log, credStartFloor(), credSigned(c.directory)).floor : credStartFloor();
    const directory = all[all.length - 1];
    const checked = m.credCheckDirectory(log, floor, directory);
    eq(String(checked.floor.counter), String(BigInt(floor.counter) + 1n), c.name);
    for (const manifest of all.slice(freshRows.length, all.length - 1)) {
      const scopeHmac = m.credStatementParse("manifest", manifest.statement).manifest.scopeHmac;
      eq(m.credCheckManifest(log, checked.floor, directory, scopeHmac, manifest).type, "pinned", c.name);
      freshRows.forEach((row, i) => {
        if (row.scopeHmac === scopeHmac) m.credCheckRow(log, checked.floor, directory, scopeHmac, manifest, row.nameHmac, all[i], row.valueC1, row.nameC1);
      });
    }
  }
  eq(routine, [
    "a_new_key_from_the_service", "a_session_ended", "a_new_key_with_its_sessions_row",
    "the_last_session_ended", "a_connection_ticked_as_a_whole", "another_connection_ticked",
    "only_the_secret_changed", "built_in_tools_ticked", "agent_tools_ticked_moved_and_removed",
    "a_built_in_tools_text_put_back", "an_mcp_server_off",
  ]);
});
check("credentials: a commit that breaks a rule, or isn't on a verified state, is refused", () => {
  const log = credLog();
  eq(cred.commits.refused.length, 48);
  // A manifest that isn't the directory's pin, or isn't its scope's, is
  // refused by the binding's own check of the state, in the reader's words.
  const bindingsWords = {
    a_stale_manifest: "the manifest counter isn't the directory's pin",
    a_manifest_of_another_scope: "the manifest's scope_hmac isn't the scope asked for (not in the directory)",
  };
  for (const c of cred.commits.refused) {
    const [code, detail] = credRefusal(() => new m.CredCommit(log, credCommitInput(c), credChangesOf(c), c.signer));
    eq(code, c.class, c.name);
    eq(detail, bindingsWords[c.name] ?? c.reason, c.name);
  }
  // What the binding checks itself before the core builds: the directory
  // against the app's floor, each manifest as the directory's pin, and a
  // first commit only on a floor that saw no directory.
  const c = cred.commits.cases.find((x) => x.name === "a_new_key_from_the_service");
  const build = (of, edit) => {
    const input = credCommitInput(of);
    edit(input);
    return new m.CredCommit(log, input, credChangesOf(of), "mgr-1");
  };
  build(c, () => {});
  eq(credRefusal(() => build(c, (i) => { i.directory.signature[7] ^= 1; }))[0], "bad_signature", "a forged directory");
  eq(credRefusal(() => build(c, (i) => { i.floor = { counter: 1n << 40n, hash: null }; }))[0], "mismatch", "below the floor");
  eq(credRefusal(() => build(c, (i) => { i.scopes[0].manifest.signature[7] ^= 1; }))[0], "bad_signature", "a forged manifest");
  eq(credRefusal(() => build(c, (i) => { i.directory = null; })), ["mismatch", "a scope's manifest isn't the directory's pin"]);
  const first = cred.commits.cases[0];
  eq(first.directory, null, "the account's first commit");
  eq(credRefusal(() => build(first, (i) => { i.floor = { counter: 3n, hash: null }; }))[0], "counter_refused");
  eq(credRefusal(() => build(first, (i) => { i.index.key = i.index.key.slice(1); }))[0], "malformed", "a short index key");
});
check("credentials: a commit at its size is taken, one over it refused", () => {
  const z = cred.commits.size;
  const scope = credScopeOf(z.scope);
  const put = (i, length) => ({
    type: "put", scope, reference: `LARGE_${String(i).padStart(3, "0")}`,
    content: { type: "value", value: "x".repeat(length), sessions: [z.session] },
  });
  const build = (last) => {
    const changes = [{ type: "add_scope", scope, key: credKeyOf(z) }];
    for (let i = 0; i < z.rows; i++) changes.push(put(i, i === z.rows - 1 ? last : z.largest));
    const input = { signer: credSigner, index: credKeyOf(cred.commits.index), floor: credStartFloor(), directory: null, scopes: [] };
    return new m.CredCommit(credLog(), input, changes, credSigner);
  };
  const [at, over] = z.cases;
  eq(at.size, z.max);
  eq(build(at.last).size(), at.size);
  eq(credRefusal(() => build(over.last)), [over.class, over.reason]);
});
check("credentials: a commit's keys, granted to current hosts", () => {
  const log = credLog();
  const store = credStore();
  eq(cred.commits.grants.length, 4);
  for (const g of cred.commits.grants) {
    eq(g.device_id, credDevice.deviceId);
    const toGrant = credKeyToGrantOf(g.grant);
    // The vector's ephemeral: its seal and its statement byte for byte;
    // signed as any one statement, with a fresh confirmation.
    const made = m.credGrantRequestWithIkm(log, "mgr-1", toGrant, credKeyOf(g), credDevice, unhex(g.ikm_e));
    eq([hex(made.sealed.encappedKey), hex(made.sealed.ciphertext), hex(made.statement)], [g.encapped_key, g.ciphertext, g.statement]);
    const sr = new m.CredStatementRequest(log, "grant", made.statement, "mgr-1", "mgr-1").signRequest();
    eq([sr.purpose, sr.freshConfirmation], ["credentials", true]);
    eq(hex(m.signCredStatement(store, log, "grant", made.statement, "mgr-1", "mgr-1")), g.signature);
    // A fresh ephemeral: another seal, which its statement names; the host
    // takes it.
    const fresh = m.credGrantRequest(log, "mgr-1", toGrant, credKeyOf(g), credDevice);
    eq(hex(fresh.sealed.encappedKey) !== g.encapped_key, true);
    const parsed = m.credStatementParse("grant", fresh.statement).grant;
    eq([parsed.sealedHash, parsed.kid, parsed.scopeHmac ?? null, String(parsed.dirCounter), parsed.grantType, parsed.deviceId, hex(parsed.devicePub)],
      [fresh.sealed.sealedHash, toGrant.kid, toGrant.scopeHmac, String(toGrant.dirCounter), toGrant.grantType, credDevice.deviceId, cred.derived.device_pub]);
    const signature = m.signCredStatement(store, log, "grant", fresh.statement, "mgr-1", "mgr-1");
    m.verifyCredStatement(log, "grant", fresh.statement, signature, credDevice, null);
  }
  eq(cred.commits.grants_refused.length, 4);
  for (const g of cred.commits.grants_refused) {
    const to = { deviceId: g.device_id, devicePub: unhex(g.device_pub) };
    eq(credRefusal(() => m.credGrantRequest(log, "mgr-1", credKeyToGrantOf(g.grant), credKeyOf(g), to)), [g.class, g.reason], g.about);
  }
  // A signer a reader refuses signs no grant.
  const g0 = cred.commits.grants[0];
  eq(credRefusal(() => m.credGrantRequest(log, "viewer-1", credKeyToGrantOf(g0.grant), credKeyOf(g0), credDevice))[0], "signer_not_manager");
  // The keys a committed directory pins; never from one the app didn't verify.
  const held = cred.commits.held;
  eq(held.keys.length, 5);
  for (const k of held.keys) {
    const get = () =>
      k.scope
        ? m.credKeyToGrantScope(log, credStartFloor(), credSigned(held.directory), credKeyOf(cred.commits.index), credScopeOf(k.scope))
        : m.credKeyToGrantIndex(log, credStartFloor(), credSigned(held.directory));
    if (k.expect) eq(credGrantStr(get()), credGrantStr(credKeyToGrantOf(k.expect)), str(k));
    else eq(credRefusal(get), [k.class, k.reason], str(k));
  }
  const forged = credSigned(held.directory);
  forged.signature[9] ^= 1;
  eq(credRefusal(() => m.credKeyToGrantIndex(log, credStartFloor(), forged))[0], "bad_signature");
});
check("credentials: who holds which key, and what a list's change calls for", () => {
  const h = cred.holders;
  const view = (j) => ({
    hosts: j.hosts ?? [],
    groups: j.groups.map((p) => ({ groupId: p.group_id, hosts: p.hosts ?? [], repos: p.repos ?? [] })),
  });
  const good = view(h.called_for[0].view);
  eq(h.invalid.length, 10);
  for (const c of h.invalid) {
    eq(credRefusal(() => m.credKeysCalledFor(view(c), [])), ["malformed", c.reason], str(c));
    // As either side of a change, too.
    eq(credRefusal(() => m.credChangeCallsFor(good, view(c), [])), ["malformed", c.reason], str(c));
    eq(credRefusal(() => m.credChangeCallsFor(view(c), good, [])), ["malformed", c.reason], str(c));
  }
  eq(h.called_for.length, 4);
  for (const c of h.called_for) {
    eq(m.credKeysCalledFor(view(c.view), credScopesOf(c.scopes)), c.expect.map((e) => ({ hostId: e.host_id, scopes: credScopesOf(e.scopes) })), c.about);
  }
  eq(h.changes.length, 6);
  for (const c of h.changes) {
    eq(m.credChangeCallsFor(view(c.before), view(c.after), credScopesOf(c.scopes)),
      { indexKey: c.expect.index_key, newKeys: credScopesOf(c.expect.new_keys), deleted: credScopesOf(c.expect.deleted) }, c.name);
  }
});

// ------------------------------------------------------------ the host lock
// designs/protocol/fixtures/credentials/host-lock-v1.json (designs/
// credentials.md, "Lock by hand, and the off switch"), over the credentials
// vectors' device list: the statement read strictly, a manager's
// HostLockRequest (the host's previous statement passed as a Station gave
// it, {statement, signature} or null; its counter, the confirmation the core
// says it asks and the purpose its signRequest() carries), the signer, and
// the three verifiers (a Station's, a custodian's, the host's own), every
// refusal by class and reason: the same checks as Kotlin and Swift.
// Counters are bigints; a request's time goes in as a number (ms) and comes
// out a bigint.
const hl = JSON.parse(readFileSync(join(fixturesDir, "credentials", "host-lock-v1.json"), "utf8"));
const hlFields = (l) => ({ account: l.account, signer: l.signer, hostId: l.hostId, counter: String(l.counter), locked: l.locked, auto: l.auto, time: String(l.time) });
const hlFrozen = () => {
  const frozen = credLog();
  frozen.extend([str(credList.fork)], { wallMs: credList.now.wall_ms, monoMs: credList.now.mono_ms, bootId: credList.now.boot_id });
  eq(frozen.frozen() != null, true, "the fork freezes the list");
  return frozen;
};
// The vectors' signers: the software store's P-256 is RFC 6979.
const hlStore = () => {
  const store = new m.SoftwareKeyStore();
  for (const mem of hl.inputs.signers) {
    if (mem.alg === "p256") store.insertP256(mem.device_id, unhex(mem.secret));
    else store.insertEd25519(mem.device_id, unhex(mem.secret));
  }
  return store;
};
check("host lock: statements read strictly, and refused by every function that takes one", () => {
  const log = credLog();
  eq(hl.statements.length, 10);
  for (const c of hl.statements) {
    eq(hlFields(m.hostLockParse(unhex(c.statement))),
      { account: c.account, signer: c.signer, hostId: c.host_id, counter: c.counter, locked: c.locked, auto: c.auto, time: c.time }, c.name);
  }
  eq(hl.parse_refused.length, 28);
  for (const c of hl.parse_refused) {
    const statement = unhex(c.statement);
    const expect = [c.class, c.reason];
    eq(credRefusal(() => m.hostLockParse(statement)), expect, c.name);
    eq(credRefusal(() => m.verifyHostLock(log, statement, new Uint8Array(64), 0n)), expect, c.name);
    eq(credRefusal(() => m.verifyHostLockForCustodian(log, statement, new Uint8Array(64), 0n)), expect, c.name);
    eq(credRefusal(() => m.verifyHostLockForHost(log, statement, new Uint8Array(64), "dev-1", 0n)), expect, c.name);
    const previous = { statement, signature: new Uint8Array(64) };
    eq(credRefusal(() => new m.HostLockRequest(log, "mgr-1", "dev-1", true, true, 1, previous, "mgr-1")), expect, c.name);
  }
});
check("host lock: a manager's request sets the counter and says its confirmation (routine, or fresh toward access)", () => {
  const log = credLog();
  const frozen = hlFrozen();
  const store = hlStore();
  eq(hl.requests.length, 89);
  let routine = 0;
  let fresh = 0;
  let refused = 0;
  // After a previous statement that can't be checked (its signer isn't a
  // current manager): how many asked the fresh confirmation, how many none.
  const unchecked = [0, 0];
  for (const c of hl.requests) {
    const list = c.frozen ? frozen : log;
    // The previous statement, passed through as a Station gave it.
    const previous = () => (c.previous === null ? null : { statement: unhex(c.previous.statement), signature: unhex(c.previous.signature) });
    const build = () =>
      new m.HostLockRequest(list, c.signer, c.host_id, c.locked, c.auto, Number(c.time), previous(), c.signer);
    if (c.expect.class !== undefined) {
      eq(credRefusal(build), [c.expect.class, c.expect.reason], c.name);
      refused++;
      continue;
    }
    const request = build();
    // The confirmation, and the purpose the key is asked with.
    const confirmation = request.confirmation();
    eq(confirmation, c.expect.confirmation, c.name);
    if (confirmation === "fresh") fresh++;
    else routine++;
    const sr = request.signRequest();
    eq(sr.purpose, confirmation === "fresh" ? "host_lock" : "host_lock_routine", c.name);
    eq(sr.freshConfirmation, confirmation === "fresh", c.name);
    eq(sr.keyId, c.signer, c.name);
    eq(sr.label, "atem-host-lock-v1");
    eq(sr.bodyJson ?? null, null, "no body");
    eq(hex(sr.input), c.expect.statement, "the statement is the input");
    // The statement: the counter set, the fields as asked.
    eq(hex(request.statementBytes()), c.expect.statement, c.name);
    const lock = request.statement();
    eq(hlFields(lock),
      { account: hl.inputs.account, signer: c.signer, hostId: c.host_id, counter: c.expect.counter, locked: c.locked, auto: c.auto, time: c.time }, c.name);
    eq(hlFields(m.hostLockParse(request.statementBytes())), hlFields(lock), c.name);
    // Signed at once: the vectors' signature, which a Station takes.
    const signature = m.signHostLock(store, request);
    eq(hex(signature), c.expect.signature, c.name);
    eq(hex(request.finish(signature)), c.expect.signature, c.name);
    eq(hlFields(m.verifyHostLock(list, request.statementBytes(), signature, lock.counter - 1n)), hlFields(lock), c.name);
    // A custodian that saw the previous statement takes it, and again once
    // seen.
    for (const seen of [lock.counter - 1n, lock.counter]) {
      eq(hlFields(m.verifyHostLockForCustodian(list, request.statementBytes(), signature, seen)), hlFields(lock), c.name);
    }
    const before = previous();
    if (before === null) {
      eq([String(lock.counter), confirmation], ["1", "routine"], c.name);
      continue;
    }
    const beforeCounter = m.hostLockParse(before.statement).counter;
    eq(String(lock.counter), String(beforeCounter + 1n), c.name);
    // One a custodian can't check leaves only `locked` set with `auto` clear
    // routine.
    let cantBeChecked = null;
    try {
      m.verifyHostLockForCustodian(list, before.statement, before.signature, beforeCounter);
    } catch (e) {
      cantBeChecked = e.code;
    }
    if (cantBeChecked !== null) {
      eq(cantBeChecked, "signer_not_manager", c.name);
      eq(confirmation === "routine", c.locked && !c.auto, c.name);
      unchecked[confirmation === "fresh" ? 0 : 1]++;
    }
  }
  eq([routine, fresh, refused], [25, 23, 41]);
  eq(unchecked, [14, 7]);
  // finish takes only the signer's signature over the held statement.
  const request = new m.HostLockRequest(log, "mgr-1", "dev-1", false, true, 7, null, "mgr-1");
  eq(credRefusal(() => request.finish(new Uint8Array(63))), ["bad_signature", "a signature is 64 bytes"]);
  const other = new m.HostLockRequest(log, "mgr-1", "dev-1", false, true, 7, null, "mgr-old");
  eq(credRefusal(() => m.signHostLock(store, other))[0], "bad_signature");
});
check("host lock: a Station verifies, each refusal by its class and reason", () => {
  const log = credLog();
  const frozen = hlFrozen();
  eq(hl.verify.length, 40);
  let accepted = 0;
  for (const c of hl.verify) {
    const verify = () => m.verifyHostLock(c.frozen ? frozen : log, unhex(c.statement), unhex(c.signature), BigInt(c.held_counter));
    if (c.expect.accepted) {
      eq(hlFields(verify()), hlFields(m.hostLockParse(unhex(c.statement))), c.name);
      accepted++;
    } else {
      eq(credRefusal(verify), [c.expect.class, c.expect.reason], c.name);
    }
  }
  eq(accepted, 8);
});
check("host lock: a custodian verifies the statement it read, its counter not below the highest it has seen", () => {
  const log = credLog();
  const frozen = hlFrozen();
  eq(hl.verify_for_custodian.length, 42);
  let accepted = 0;
  let again = 0;
  for (const c of hl.verify_for_custodian) {
    const seen = BigInt(c.highest_seen);
    const verify = () => m.verifyHostLockForCustodian(c.frozen ? frozen : log, unhex(c.statement), unhex(c.signature), seen);
    if (c.expect.accepted) {
      const lock = verify();
      eq(hlFields(lock), hlFields(m.hostLockParse(unhex(c.statement))), c.name);
      eq(lock.counter >= seen, true, c.name);
      if (lock.counter === seen) again++;
      accepted++;
    } else {
      eq(credRefusal(verify), [c.expect.class, c.expect.reason], c.name);
    }
  }
  // Two of them the statement the custodian saw already, read again.
  eq([accepted, again], [11, 2]);
});
check("host lock: the host verifies its own, a past manager's only when it takes access away, on a frozen list too", () => {
  const log = credLog();
  const frozen = hlFrozen();
  eq(hl.verify_for_host.length, 48);
  let accepted = 0;
  // On a frozen list: accepted, and refused by another code than list_frozen.
  const onFrozen = [0, 0];
  for (const c of hl.verify_for_host) {
    const verify = () =>
      m.verifyHostLockForHost(c.frozen ? frozen : log, unhex(c.statement), unhex(c.signature), c.host_id, BigInt(c.applied_counter));
    if (c.expect.accepted) {
      eq(hlFields(verify()), hlFields(m.hostLockParse(unhex(c.statement))), c.name);
      accepted++;
      if (c.frozen) onFrozen[0]++;
    } else {
      eq(credRefusal(verify), [c.expect.class, c.expect.reason], c.name);
      eq(c.expect.class !== "list_frozen", true, c.name);
      if (c.frozen) onFrozen[1]++;
    }
  }
  eq(accepted, 13);
  eq(onFrozen, [3, 8]);
});

// ------------------------------------------------- the owner's commands
// The owner's commands over designs/protocol/fixtures/session/
// commands-v1.json (session-v1 R9.19), against the credentials vectors' device
// list and signers: the statement read strictly, a device's CommandRequest
// (its bytes, the fresh confirmation it asks, its finish and the synchronous
// signer), what the builder refuses before the person is asked, a text's
// problem, and each message a host sends, read or refused with why. (The
// connection's requests and sends: tests/no_lock_during_signing.rs.)
const cmd = JSON.parse(readFileSync(join(fixturesDir, "session", "commands-v1.json"), "utf8"));
const cmdStatement = (f) => ({
  account: f.account, signer: f.signer, hostId: f.host_id, channelId: f.channel_id,
  ageMs: f.age_ms, runId: f.run_id,
  run: f.kind === "on" ? null : { sessionId: f.session_id, processGen: f.process_gen, text: f.text, inChat: f.kind === "chat" },
});
check("commands: each statement read, signed with a fresh confirmation and finished, or refused with why", () => {
  const log = credLog();
  const store = hlStore();
  eq(cmd.statements.length, 13);
  for (const c of cmd.statements) {
    const statement = cmdStatement(c.fields);
    same(m.commandStatementRead(unhex(c.statement)), statement, c.name);
    const request = new m.CommandRequest(log, statement, statement.signer);
    same(request.statement(), statement, c.name);
    eq(hex(request.statementBytes()), c.statement, c.name);
    const sr = request.signRequest();
    eq([sr.keyId, sr.purpose, sr.freshConfirmation, sr.label, hex(sr.input), sr.bodyJson ?? null],
      [statement.signer, "command", true, "atem-command-v1", c.statement, null], c.name);
    for (const signed of [request.finish(unhex(c.signature)), m.signCommand(store, request)]) {
      eq([hex(signed.statement), hex(signed.signature)], [c.statement, c.signature], c.name);
    }
    throwsCode(() => request.finish(new Uint8Array(64).fill(1)), "bad_signature");
    throwsCode(() => m.signCommand(store, new m.CommandRequest(log, statement, "mgr-old")), "bad_signature");
  }
  eq(cmd.parse_refused.length, 57);
  for (const c of cmd.parse_refused) refusedFor(() => m.commandStatementRead(unhex(c.statement)), c.why, c.name);
  const frozen = hlFrozen();
  eq(cmd.requests_refused.length, 18);
  for (const c of cmd.requests_refused) {
    const e = throwsCode(() => new m.CommandRequest(c.frozen ? frozen : log, cmdStatement(c.fields), "k"), c.detail);
    eq(e.kind, "request", c.name);
  }
  eq(cmd.texts.length, 164);
  for (const c of cmd.texts) eq(m.commandTextProblem(c.text) ?? null, c.problem, c.name);
  eq(cmd.chat_texts.length, 31);
  for (const c of cmd.chat_texts) eq(m.isChatCommand(c.text), c.chat, c.name);
  // A `!` command's two calls on a connection.
  for (const call of ["chatCommandRequest", "submitChatCommand"]) eq(typeof m.ClientConnection.prototype[call], "function", call);
});
check("commands: each message a host sends, read or refused with why", () => {
  const camel = (k) => k.replace(/_./g, (c) => c[1].toUpperCase());
  const run = (r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [camel(k), v]));
  eq(cmd.read.length, 17);
  for (const c of cmd.read) {
    const { v, op, id, ...data } = c.message.data;
    const want = { type: op, ...run(data) };
    // An event has no `re`.
    if (op === "commands" || op === "command") want.re ??= null;
    if (want.run) want.run = run(want.run);
    if (want.runs) want.runs = want.runs.map(run);
    same(m.commandMessageRead(str(c.message)), want, c.name);
  }
  eq(cmd.refused.length, 39);
  for (const c of cmd.refused) refusedFor(() => m.commandMessageRead(str(c.message)), c.why, c.name);
  for (const c of cmd.requests) refusedFor(() => m.commandMessageRead(str(c.message)), "op", c.name);
  eq(cmd.not_strict.length, 4);
  for (const c of cmd.not_strict) throwsCode(() => m.commandMessageRead(c.message_json), "not_strict_json");
});

// ------------------------------------------------------- unlock custody
// Unlock custody (#234) over designs/protocol/fixtures/custody/
// custody-v1.json, r9-vectors-push-hint's unlock part and
// r9-vectors-station-calls' custody section: the same checks as Kotlin and
// Swift. The software store opens (JS has no HPKE of its own: the two
// phases take the vector's key where a read accepts).
const cust = JSON.parse(readFileSync(join(fixturesDir, "custody", "custody-v1.json"), "utf8"));
const custKeys = cust.inputs.keys;
const custChain = cust.chain.map((c) => str(c.entry));
const custLogs = {};
for (let h = 1; h <= custChain.length; h++) {
  custLogs[h] = m.MembershipLog.verify(cust.inputs.account_id, cust.inputs.genesis_hash, custChain.slice(0, h),
    { wallMs: 1793264500000, monoMs: 1000, bootId: "boot-1" });
}
const custObjects = Object.fromEntries(cust.objects.map((o) => [o.name, str(o.object)]));
const custDetails = Object.fromEntries(cust.objects.map((o) => [o.name, o.details]));
const custStore = new m.SoftwareKeyStore();
for (const [name, k] of Object.entries(custKeys)) {
  if (k.auth_secret) {
    if (k.auth_alg === "p256") custStore.insertP256(name, unhex(k.auth_secret));
    else custStore.insertEd25519(name, unhex(k.auth_secret));
    custStore.insertX25519(`${name}/enc`, unhex(k.enc_secret));
  }
}
function custody(f) {
  try {
    f();
  } catch (e) {
    if (e.kind === "custody") return e;
    throw new Error(`not a custody refusal: ${e.kind}/${e.code}/${e.detail}`);
  }
  throw new Error("expected a custody refusal");
}
const custFloor = (f) => (f == null ? undefined : { hostTrustGen: f.host_trust_gen, epoch: f.epoch, bodyHash: f.body_hash });
const floorJson = (f) => ({ host_trust_gen: f.hostTrustGen, epoch: f.epoch, body_hash: f.bodyHash });
const custRequest = (name) => cust.requests.find((r) => r.name === name);
const custGrant = (name) => cust.grants.find((g) => g.name === name);
const CHECK_NOW = 1793264160000;
check("custody: the custodians and standings at every head", () => {
  for (const [head, log] of Object.entries(custLogs)) {
    eq(log.head().hash, cust.heads[head].hash, `head ${head}`);
    if (!cust.custodians[head]) continue;
    eq(m.custodyCustodians(log).map((c) => c.deviceId), cust.custodians[head], `custodians at ${head}`);
  }
  eq(m.custodyStanding(custLogs[13], "dev-desk"), "not_p256");
  eq(m.custodyStanding(custLogs[13], "dev-newmac"), "custodian");
  eq(m.custodyReadLabel(), "astation-custody-read-v1");
  eq(m.rowsRequestLabel(), "astation-rows-request-v1");
  eq(m.hostUnlockedLabel(), "astation-host-unlocked-v1");
});
check("custody: every object reads with its derived values", () => {
  let read = 0;
  for (const [name, d] of Object.entries(custDetails)) {
    if (Object.keys(d).length === 0 || name === "plaintext-31") {
      eq(custody(() => m.custodyParse(custObjects[name])).code, "malformed", name);
      continue;
    }
    read++;
    const info = m.custodyParse(custObjects[name]);
    eq(info.jcs, d.jcs, `${name}: jcs`);
    eq(hex(m.signedObjectInfo(custObjects[name]).signingInput) === d.signing_input,
      name !== "edited-after-signing" && name !== "push-hint-label", `${name}: signing input`);
    const { rotation, custodian } = info.body;
    eq(hex(m.custodySealInfo(rotation, custodian)) === d.info, name !== "other-info" && name !== "edited-after-signing", `${name}: info`);
    eq(m.custodyKeyCheck(rotation, unhex(d.storage_key)) === info.body.keyCheck,
      name !== "key-check-other" && name !== "edited-after-signing", `${name}: key_check`);
    eq(m.custodySealedHash(info.enc, info.ct) === info.body.sealedHash, name !== "sealed-hash-other", `${name}: sealed_hash`);
    eq(m.custodySlotOf(custObjects[name]), { hostId: rotation.hostId, deviceId: custodian.deviceId });
  }
  eq(read, 32);
});
check("custody: every read in two phases and through the provider", () => {
  let accepted = 0;
  for (const c of cust.reads) {
    const log = custLogs[c.head];
    const now = m.custodianNow(c.custodian_now, 0);
    const object = custObjects[c.object];
    const outcome = (f) => {
      try {
        const opened = f();
        eq(hex(opened.storageKey), c.expect.storage_key, c.name);
        eq(floorJson(opened.floor), c.expect.floor_after, c.name);
        return "accepted";
      } catch (e) {
        if (e.kind !== "custody") throw e;
        return e.code;
      }
    };
    const through = outcome(() => m.custodyReadCopy(custStore, log, object, c.reader, custFloor(c.floor), now, `${c.reader}/enc`));
    eq(through, c.expect.outcome, c.name);
    // The two phases: the checks, then what the open gave.
    const phased = outcome(() => {
      const checked = m.custodyCheckCopy(log, object, c.reader, custFloor(c.floor), now);
      return checked.finishOpen(through === "accepted" ? unhex(c.expect.storage_key) : undefined);
    });
    eq(phased === c.expect.outcome || (phased === "open_failed" && c.expect.outcome === "key_check_mismatch"), true, `${c.name}: ${phased}`);
    if (through === "accepted") accepted++;
  }
  eq(accepted, 10);
  const first = cust.reads[0];
  eq(custody(() => m.custodyReadCopy(custStore, custLogs[first.head], custObjects[first.object], "dev-mac", undefined,
    first.custodian_now, "no such key")).code, "unavailable");
});
check("custody: every bridge", () => {
  const now = cust.reads[0].custodian_now;
  for (const c of cust.bridges) {
    try {
      const floor = m.custodyCheckBridge(custLogs[c.head], custObjects[c.object], c.handing, c.receiver, undefined, now, unhex(c.storage_key));
      eq(c.expect.outcome, "accepted", c.name);
      eq(floorJson(floor), c.expect.floor_after, c.name);
    } catch (e) {
      if (e.kind !== "custody") throw e;
      eq(e.code, c.expect.outcome, c.name);
    }
  }
});
check("custody: every Station sequence, and what the Station keeps", () => {
  let puts = 0;
  const outcomes = new Set();
  const text = (b) => (b == null ? null : Buffer.from(b).toString("utf8"));
  for (const seq of cust.station) {
    // The Station's slots hold bytes, as the core takes them.
    const slots = new Map();
    for (const step of seq.steps) {
      const log = custLogs[step.head];
      for (const [key, copy] of [...slots]) {
        const [hostId, deviceId] = JSON.parse(key);
        if (!m.custodyStationKeeps({ hostId, deviceId }, copy, log)) slots.delete(key);
      }
      const object = custObjects[step.put];
      const slot = m.custodySlotOf(object);
      const held = slot ? slots.get(str([slot.hostId, slot.deviceId])) : undefined;
      const answer = m.custodyPutCheck(object, step.link_host, log, held);
      if (answer.outcome === "stored") slots.set(str([answer.slot.hostId, answer.slot.deviceId]), utf8(object));
      eq(answer.outcome, step.expect.outcome, `${seq.name} ${puts}`);
      const stored = text(answer.stored);
      eq(stored, step.expect.stored === null ? null : custObjects[step.expect.stored], `${seq.name} ${puts}`);
      const id = "5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d";
      const frame = m.relayCustodyPutAnswer(id, answer);
      eq(frame, m.relayCustodyPutResult(id, answer.outcome, stored ?? undefined));
      const read = m.relayDecodeToHost(frame);
      eq(read.type, "custody_put_result");
      eq(read.outcome, answer.outcome);
      eq(read.storedJson ?? null, stored);
      outcomes.add(answer.outcome);
      puts++;
    }
  }
  eq(puts, 38);
  eq(outcomes.size, 15);
  for (const c of cust.station_keeps) {
    const slot = m.custodySlotOf(custObjects[c.copy]);
    for (const [head, kept] of Object.entries(c.kept_at)) {
      eq(m.custodyStationKeeps(slot, utf8(custObjects[c.copy]), custLogs[head]), kept, `${c.copy} at ${head}`);
    }
  }
  // A slot whose bytes aren't UTF-8 counts as empty: the put replaces it.
  const replaced = m.custodyPutCheck(custObjects["e1-dev-mac"], "host-a", custLogs[6], new Uint8Array([0xff, 0xfe, 0x7b, 0x80]));
  eq([replaced.outcome, replaced.slotUnreadable], ["stored", true]);
});
check("custody: the custody file's unlock hints", () => {
  const at7 = custLogs[7];
  const book = new m.PushHintBook();
  const opens = [];
  for (const c of cust.unlock_hints) {
    const json = str(c.object);
    const created = c.object.body.created_at;
    m.verifyUnlockHint(json, at7, created, "relay");
    const hint = m.verifyUnlockHint(json, at7, created, "client");
    hint.checkSealed();
    eq(hex(m.signedObjectInfo(json).signingInput), c.details.signing_input);
    eq(hint.unlock().unlockId, c.object.body.unlock_id);
    eq(book.offerUnlock(hint), "accepted");
    const state = hint.state();
    if (state.type === "open") {
      const plain = hint.open(custStore, `${state.deviceId}/enc`, state.deviceId);
      eq(`{"request_hash":"${plain.requestHash}"}`, c.details.plain_jcs);
      opens.push(state.deviceId);
    } else {
      eq(state.reason, "granted");
      eq(book.isUnlockResolved(hint.unlock()), true);
    }
  }
  eq(opens, m.custodyCustodians(at7).map((c) => c.deviceId));
});
check("custody: the requests and every request check (its denial)", () => {
  for (const r of cust.requests) {
    eq(m.unlockRequestHash(unhex(r.statement)), r.request_hash);
    const info = m.unlockRequestParse(unhex(r.statement));
    eq(info.ticket, "");
    eq(typeof info.time, "bigint");
  }
  for (const c of cust.request_checks) {
    const r = custRequest(c.request);
    const now = m.custodianNow(c.custodian_wall, c.custodian_high_water);
    try {
      const checked = m.unlockCheckRequest(custLogs[c.head], c.custodian, custObjects[c.held], unhex(r.statement), unhex(r.signature), now, c.mode);
      const verdict = checked.verdict();
      eq(verdict.type, c.expect.outcome, c.name);
      eq(checked.confirmations(), c.expect.confirmations, c.name);
      if (verdict.type === "stale_key_prompt") {
        eq(verdict.staleKey.days, c.expect.days, c.name);
        eq(verdict.staleKey.host, c.expect.host, c.name);
        eq(verdict.staleKey.date, c.expect.date, c.name);
        eq(verdict.staleKey.text, c.expect.text, c.name);
      }
    } catch (e) {
      if (e.kind !== "custody") throw e;
      eq(e.code, c.expect.outcome, c.name);
      eq(e.denied.code, c.expect.outcome, c.name);
      eq(e.denied.reason, e.detail, c.name);
      eq(e.denied.held ?? null, c.expect.held ? { storageKid: c.expect.held.storage_kid, epoch: c.expect.held.epoch } : null, c.name);
      const held = e.denied.held ?? undefined;
      const denied = { code: e.denied.code, reason: e.denied.reason, ...(held ? { held } : {}) };
      m.unlockAnswerMessage("aaaaaaaa-0000-4000-8000-0000000000d3", "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b", { type: "denied", denied });
    }
  }
});
check("custody: the release logs", () => {
  for (const c of cust.release_logs) {
    const log = c.log.map((r) => ({ hostTrustGen: r.host_trust_gen, epoch: r.epoch, storageKid: r.storage_kid,
      createdAt: r.created_at, releasedAt: r.released_at }));
    const alarm = m.unlockReleaseAlarm(log, custObjects[c.read]);
    eq(alarm != null, c.expect.alarm, c.name);
    if (alarm != null) {
      eq(alarm.released, c.expect.released, c.name);
      eq(alarm.text, c.expect.text, c.name);
    }
  }
});
check("custody: every grant's wire and statement, and every grant check", () => {
  for (const g of cust.grants) {
    const wire = m.unlockGrantFromJson(str(g.wire));
    eq(hex(wire.statement), g.details.statement, g.name);
    eq(m.unlockGrantToJson(wire), m.canonicalJson(str(g.wire)), g.name);
    try {
      eq(m.unlockGrantParse(wire.statement).sealedHash === g.details.sealed_hash, g.name !== "other-sealed-hash", g.name);
    } catch (e) {
      eq(e.kind === "custody" && e.code === "malformed" && (g.name === "v1" || g.name === "extra-field"), true, g.name);
    }
  }
  for (const c of cust.grant_checks) {
    try {
      const checked = m.unlockCheckGrant(custLogs[c.host_head], m.unlockGrantFromJson(str(custGrant(c.grant).wire)),
        unhex(custRequest(c.request).statement), "acct-test-1", "host-a");
      // What the open with E gave: the vector's key (JS has no HPKE).
      eq(hex(checked.finishOpen(unhex(c.expect.storage_key))), c.expect.storage_key, c.name);
      eq(c.expect.outcome, "accepted", c.name);
    } catch (e) {
      if (e.kind !== "custody") throw e;
      eq(e.code, c.expect.outcome, c.name);
    }
  }
});
check("custody: a custodian's grant (purpose UnlockGrant, finished after the prompt)", () => {
  const r = custRequest("for-epoch-2");
  const at7 = custLogs[7];
  for (const custodian of ["dev-mac", "dev-phone"]) {
    const checked = m.unlockCheckRequest(at7, custodian, custObjects[`e2-${custodian}`], unhex(r.statement), unhex(r.signature), CHECK_NOW, "prompt");
    const key = new Uint8Array(32).fill(0xf2);
    const request = new m.UnlockGrantRequest(at7, checked, key, CHECK_NOW, custodian);
    const sr = request.signRequest();
    eq(sr.purpose, "unlock_grant", "purpose");
    eq(sr.freshConfirmation, true, "a fresh confirmation");
    eq(sr.label, "atem-unlock-grant-v2");
    eq(hex(sr.input), hex(request.statementBytes()));
    eq(JSON.parse(sr.bodyJson).confirmations, ["fresh"]);
    eq(request.confirmations(), ["fresh"]);
    eq(custody(() => m.signUnlockGrant(custStore, request, [], at7, CHECK_NOW)).code, "confirmations");
    const late = custody(() => m.signUnlockGrant(custStore, request, ["fresh"], at7, CHECK_NOW + 310000));
    eq(late.code, "time");
    eq(late.denied.code, "time");
    const wire = m.signUnlockGrant(custStore, request, ["fresh"], at7, CHECK_NOW);
    eq(m.unlockCheckGrant(at7, wire, unhex(r.statement), "acct-test-1", "host-a").signer(), custodian);
    // From the vector's ikm_e: the vector's grant (the store's P-256 is
    // RFC 6979).
    const g = custGrant(`by-${custodian}`);
    const again = m.UnlockGrantRequest.withIkm(at7, checked, key, CHECK_NOW, custodian, unhex(g.details.ikm_e));
    eq(m.unlockGrantToJson(m.signUnlockGrant(custStore, again, ["fresh"], at7, CHECK_NOW)), m.canonicalJson(str(g.wire)));
    eq(m.unlockGrantToJson(again.finish(unhex(g.details.signature), ["fresh"], at7, CHECK_NOW)), m.canonicalJson(str(g.wire)));
  }
});
check("custody: the custody_put frames", () => {
  const frames = load("r9-vectors-station-calls").custody;
  for (const c of frames.calls) {
    const f = c.fields;
    if (c.op === "custody_put") {
      eq(m.relayCustodyPut(f.request_id, str(f.object)), c.wire, c.name);
      const read = m.relayDecodeToStation(c.wire);
      eq(read.type, "custody_put", c.name);
      eq(JSON.parse(read.objectJson), f.object, c.name);
      throwsCode(() => m.relayDecodeToHost(c.wire), "wrong_message");
    } else {
      eq(m.relayCustodyPutResult(f.request_id, f.outcome, f.stored === undefined ? undefined : str(f.stored)), c.wire, c.name);
      const read = m.relayDecodeToHost(c.wire);
      eq(read.outcome, f.outcome, c.name);
      eq(read.storedJson == null ? null : JSON.parse(read.storedJson), f.stored ?? null, c.name);
      throwsCode(() => m.relayDecodeToStation(c.wire), "wrong_message");
    }
  }
  for (const c of frames.invalid) {
    const wire = c.wire ?? c.wire_fill.prefix + c.wire_fill.fill.repeat(c.wire_fill.count) + c.wire_fill.suffix;
    throwsCode(() => (c.reader === "to_station" ? m.relayDecodeToStation(wire) : m.relayDecodeToHost(wire)), c.code);
  }
  for (const c of frames.matching) {
    c.calls.forEach((put, i) => {
      eq(m.relayCustodyPutResultAnswers(put, c.result) ? "answers" : "request_id", c.verdicts[i], c.name);
    });
  }
});
check("unlock hints: verify, open, acks, refusals, sequences and the other kinds", () => {
  const hints = push.unlock_requested;
  const nowU = push.verifier_now;
  const store = new m.SoftwareKeyStore();
  for (const device of ["dev-mac", "dev-phone"]) store.insertX25519(`${device}/enc`, unhex(push.recipient_secrets[device]));
  const acks = [];
  hints.forEach((h, i) => {
    const hint = m.verifyUnlockHint(str(h), logL(), nowU, "client");
    m.verifyUnlockHint(str(h), logL(), nowU, "relay");
    hint.checkSealed();
    eq(JSON.parse(hint.ackJson()), push.unlock_requested_acks[i]);
    acks.push(hint.ackJson());
    const state = hint.state();
    if (state.type === "open") {
      const plain = hint.open(store, `${state.deviceId}/enc`, state.deviceId);
      eq(`{"request_hash":"${plain.requestHash}"}`, push.unlock_requested_details[i].plain_jcs);
      const other = state.deviceId === "dev-mac" ? "dev-phone" : "dev-mac";
      throwsCode(() => hint.open(store, `${other}/enc`, other), "malformed");
    }
  });
  eq(m.parsePushAck(m.pushAckMessage(acks)), acks);
  for (const c of push.unlock_requested_invalid_acks) throwsCode(() => m.pushAckMessage([str(c.ack)]), "malformed");
  for (const c of push.unlock_requested_invalid) {
    for (const field of ["client", "relay"]) {
      const book = new m.PushHintBook();
      for (const i of c.book) book.offerUnlock(m.verifyUnlockHint(str(hints[i]), logL(), c.now, field));
      let got;
      try {
        book.offerUnlock(m.verifyUnlockHint(str(c.hint), logL(), c.now, field));
        got = "accepted";
      } catch (e) {
        got = e.code;
      }
      eq(got, c[field], `${c.name} (${field})`);
    }
  }
  for (const seq of push.unlock_requested_sequences) {
    const book = new m.PushHintBook();
    eq(seq.hints.map((i) => book.offerUnlock(m.verifyUnlockHint(str(hints[i]), logL(), nowU, "relay"))), seq.verdicts, seq.name);
  }
  for (const c of push.unlock_cross_kind) {
    const source = push[c.from];
    const hint = c.index === undefined ? source : source[c.index];
    throwsCode(() => (c.verifier === "unlock" ? m.verifyUnlockHint(str(hint), logL(), nowU, "client")
      : m.verifyPushHint(str(hint), logL(), nowU, "client")), c.code);
  }
});
check("unlock ops: every message read or refused, and the resend digests", () => {
  const readers = { unlock_get: m.unlockGetRead, unlock_answer: m.unlockAnswerRead, unlock_pending: m.unlockPendingRead,
    unlock_result: m.unlockResultRead };
  for (const c of push.unlock_ops) {
    let ok = true;
    try {
      readers[c.op](str(c.message));
    } catch (e) {
      eq(e.code, "malformed", c.name);
      ok = false;
    }
    eq(ok, c.valid, c.name);
  }
  for (const c of push.unlock_same_answers) {
    const a = m.unlockAnswerRead(str(c.a));
    const b = m.unlockAnswerRead(c.b_raw ?? str(c.b));
    eq(a.digest, c.a_digest_hex, c.name);
    eq(a.digest === b.digest, c.same, c.name);
  }
  eq(m.unlockAllowed(["host.unlock"]), true);
  eq(m.unlockAllowed([]), false);
});


// --------------------------------------------------------- K rotation v2
// K rotation v2 (#234) over designs/protocol/fixtures/keys/keys-v1.json and
// r9-vectors-push-hint's key part: the same checks as Kotlin and Swift.
const kv = JSON.parse(readFileSync(join(fixturesDir, "keys", "keys-v1.json"), "utf8"));
const kvChain = kv.chain.map((c) => str(c.entry));
const kvLogs = {};
for (let h = 6; h <= kvChain.length; h++) {
  kvLogs[h] = m.MembershipLog.verify(kv.inputs.account_id, kv.inputs.genesis_hash, kvChain.slice(0, h),
    { wallMs: kv.inputs.judge_now, monoMs: 1000, bootId: "boot-1" });
}
const kvStore = new m.SoftwareKeyStore();
for (const [name, k] of Object.entries(kv.inputs.keys)) {
  if (k.auth_alg === "p256") kvStore.insertP256(name, unhex(k.auth_secret));
}
const kvRecord = (name) => [...kv.statements, ...kv.grants].find((r) => r.name === name);
const kvHost = { deviceId: kv.inputs.host.device_id, devicePub: unhex(kv.inputs.host.device_pub) };
const kvK = (kid) => unhex(kv.inputs.k[kid].secret);
const KID1 = "b982533d";
const KID2 = "7a3c9e10";
const kcanon = (v) => m.canonicalJson(typeof v === "string" ? v : str(v));
check("keys: the order at each head", () => {
  for (const h of kv.heads) {
    eq(m.keyCurrentKid(kvLogs[h.seq]) ?? null, h.current_kid, `head ${h.seq}`);
    eq(m.keyListedKids(kvLogs[h.seq]), h.listed, `head ${h.seq}`);
  }
});
check("keys: a manager's states are the vectors (purpose KeyState, routine)", () => {
  for (const [name, head, signer, mode, kid] of [
    ["S1", 8, "dev-mac", "enabling", KID1], ["S2", 8, "dev-mac", "on", KID1], ["S4", 11, "dev-mac", "enabling", KID2],
    ["S5", 11, "dev-mac", "on", KID2], ["S6", 11, "dev-laptop", "enabling", KID2],
  ]) {
    const request = m.keyStateRequest(kvLogs[head], signer, mode, kid);
    const sr = request.signingRequest(signer);
    eq(sr.purpose, "key_state", name);
    eq(sr.freshConfirmation, false, name);
    eq(sr.label, "atem-account-state-v2");
    eq(hex(sr.input), hex(request.statementBytes()));
    const signed = m.signKeyStatement(kvStore, signer, request);
    eq(signed.type, "state");
    const r = kvRecord(name);
    eq(hex(signed.state.statement), r.statement_hex, name);
    eq(hex(signed.state.signature), r.signature_hex, name);
    eq(m.keyStateToJson(signed.state), kcanon(r.wire), name);
    eq(m.keyStateParse(signed.state.statement).signer, signer);
  }
});
check("keys: a manager's grants (purpose KeyGrant, routine) name this host and kid; with the vectors' ephemeral, the vectors' bytes", () => {
  const request = m.keyGrantRequest(kvLogs[11], "dev-mac", kvHost, KID2, kvK(KID2));
  const sr = request.signingRequest("dev-mac");
  eq(sr.purpose, "key_grant");
  eq(sr.freshConfirmation, false);
  const grant = m.signKeyStatement(kvStore, "dev-mac", request).grant;
  const fields = m.keyGrantParse(grant.statement);
  eq(fields.deviceId, "host-a");
  eq(fields.kid, KID2);
  eq(hex(m.keyGrantFromJson(m.keyGrantToJson(grant)).statement), hex(grant.statement));
  for (const [name, head, signer, kid] of [["G1", 8, "dev-mac", KID1], ["G2", 11, "dev-mac", KID2], ["G3", 11, "dev-laptop", KID2]]) {
    const r = kvRecord(name);
    const again = m.keyGrantRequestWithIkm(kvLogs[head], signer, kvHost, kid, kvK(kid), unhex(r.ikmE_hex));
    const g = m.signKeyStatement(kvStore, signer, again).grant;
    eq(m.keyGrantToJson(g), kcanon(r.wire), name);
    eq(hex(m.keyGrantInfo("acct-test-1", "host-a", kvHost.devicePub, kid)), r.info_hex, name);
  }
});
check("keys: the builders refuse before signing as a host would", () => {
  const at11 = kvLogs[11];
  throwsCode(() => m.keyStateRequest(at11, "dev-mac", "on", KID1), "not_current_kid");
  throwsCode(() => m.keyStateRequest(at11, "dev-mac", "on", "00000000"), "kid_not_listed");
  throwsCode(() => m.keyStateRequest(at11, "dev-phone", "on", KID2), "signer_not_manager");
  throwsCode(() => m.keyStateRequest(at11, "dev-desk", "on", KID2), "signer_not_p256");
  throwsCode(() => m.keyStateRequest(at11, "dev-nobody", "on", KID2), "signer_unknown");
  throwsCode(() => m.keyGrantRequest(at11, "dev-mac", { ...kvHost, deviceId: "host-b" }, KID2, kvK(KID2)), "mismatch");
});
check("keys: every state judged at every head", () => {
  let judged = 0;
  for (const j of kv.judgements) {
    if (j.kind !== "state" || typeof j.head !== "number") continue;
    const r = kvRecord(j.item);
    let got = null;
    try {
      m.keyCheckState(kvLogs[j.head], unhex(r.statement_hex), unhex(r.signature_hex));
    } catch (e) {
      eq(e.kind, "keys");
      got = e.code;
    }
    eq(got, j.code, `${j.item} at ${j.head}`);
    judged++;
  }
  eq(judged > 100, true);
});
check("keys: the host.keys messages read or refused", () => {
  for (const c of kv.key_ops.key_info) {
    let ok = true;
    try { m.keyInfoRead(c.text); } catch (e) { ok = false; }
    eq(ok, c.valid, `key_info ${c.name}`);
  }
  for (const c of kv.key_ops.key_put_result) {
    let ok = true;
    try { m.keyPutResultRead(c.text); } catch (e) { ok = false; }
    eq(ok, c.valid, `key_put_result ${c.name}`);
  }
  const id = "aaaaaaaa-0000-4000-8000-0000000000f1";
  eq(m.keyGetMessage(id), kcanon(kv.key_ops.key_get[0].text));
  const r4 = kvRecord("S4");
  const state = { statement: unhex(r4.statement_hex), signature: unhex(r4.signature_hex) };
  const g2 = m.keyGrantFromJson(str(kvRecord("G2").wire));
  const g1 = m.keyGrantFromJson(str(kvRecord("G1").wire));
  eq(m.keyPutMessage(id, state, [g2, g1]), kcanon(kv.key_ops.key_put.find((c) => c.name === "state_and_grants").text));
  throwsCode(() => m.keyPutMessage(id, undefined, []), "malformed");
  eq(m.keysAllowed(["host.keys"]), true);
  eq(m.keysAllowed(["host.unlock"]), false);
  const on = m.keyInfoRead(kv.key_ops.key_info.find((c) => c.name === "on_needed").text);
  eq(on.need, "on");
  eq(m.keyVerifyMigrationReport(kvK(KID2), "acct-test-1", "host-a", KID2, r4.state_hash, on.migration), true);
  eq(m.keyVerifyMigrationReport(kvK(KID1), "acct-test-1", "host-a", KID2, r4.state_hash, on.migration), false);
  eq(m.keyVerifyMigrationReport(kvK(KID2), "acct-test-1", "host-a", KID2, kvRecord("S1").state_hash, on.migration), false);
  // `remaining` is bound by the proof: one with rows left checks with its own count only.
  eq(m.keyVerifyMigrationReport(kvK(KID2), "acct-test-1", "host-a", KID2, r4.state_hash, { ...on.migration, remaining: 1 }), false);
  throwsCode(() => m.keyVerifyMigrationReport(kvK(KID2), "acct-test-1", "host-a", KID2, r4.state_hash, { ...on.migration, remaining: 0.5 }), "malformed");
  const left = m.keyInfoRead(kv.key_ops.key_info.find((c) => c.name === "migrating_with_rows_left").text);
  eq(left.migration.remaining, 37);
  eq(m.keyVerifyMigrationReport(kvK(KID2), "acct-test-1", "host-a", KID2, r4.state_hash, left.migration), true);
});
check("keys: the migration reports", () => {
  for (const r of kv.migration_reports.reports) {
    const made = m.keyMigrationReport(kvK(r.kid), r.account, r.device_id, r.kid, r.state_hash, r.remaining);
    eq(made.keyProof, r.key_proof, r.name);
    eq(made.remaining, r.remaining, r.name);
  }
  for (const c of kv.migration_reports.checks) {
    const r = kv.migration_reports.reports.find((x) => x.name === c.report);
    eq(m.keyVerifyMigrationReport(kvK(c.k_kid), c.account, c.device_id, c.kid, c.state_hash,
      { kid: r.kid, stateHash: r.state_hash, remaining: c.remaining, keyProof: r.key_proof }), c.verified);
  }
});
check("key_needed hints: verify, open, acks, refusals and the other kinds", () => {
  const hints = push.key_needed;
  const nowK = push.verifier_now;
  const store = new m.SoftwareKeyStore();
  for (const device of ["dev-mac", "dev-phone"]) store.insertX25519(`${device}/enc`, unhex(push.recipient_secrets[device]));
  hints.forEach((h, i) => {
    const hint = m.verifyKeyHint(str(h), logL(), nowK, "client");
    m.verifyKeyHint(str(h), logL(), nowK, "relay");
    hint.checkSealed();
    eq(hint.ackJson(), kcanon(push.key_needed_acks[i]));
    const state = hint.state();
    if (state.type === "open") {
      const plain = hint.open(store, `${state.deviceId}/enc`, state.deviceId);
      eq(`{"kid":"${plain.kid}","need":"${plain.need}"}`, push.key_needed_details[i].plain_jcs);
      const other = state.deviceId === "dev-mac" ? "dev-phone" : "dev-mac";
      throwsCode(() => hint.open(store, `${other}/enc`, other), "malformed");
    }
    throwsCode(() => m.verifyPushHint(str(h), logL(), nowK, "client"), "malformed");
    throwsCode(() => m.verifyUnlockHint(str(h), logL(), nowK, "client"), "malformed");
  });
  for (const c of push.key_needed_invalid) {
    for (const field of ["client", "relay"]) {
      const book = new m.PushHintBook();
      for (const i of c.book) book.offerKey(m.verifyKeyHint(str(hints[i]), logL(), c.now, field));
      let got;
      try {
        book.offerKey(m.verifyKeyHint(str(c.hint), logL(), c.now, field));
        got = "accepted";
      } catch (e) {
        got = e.code;
      }
      eq(got, c[field], `${c.name} (${field})`);
    }
  }
  const book = new m.PushHintBook();
  const open = m.verifyKeyHint(str(hints[0]), logL(), nowK, "client");
  eq(book.offerKey(open), "accepted");
  eq(book.offerKey(m.verifyKeyHint(str(hints[3]), logL(), nowK, "client")), "accepted");
  eq(book.isKeyResolved(open.need()), true);
  eq(book.offerKey(m.verifyKeyHint(str(hints[1]), logL(), nowK, "client")), "ignored_after_resolved");
});

// ---------- credential requests, lock states and automatic unlock
// designs/protocol/fixtures/credentials/cred-requests-v1.json (designs/
// credentials.md "Requests", "Lock states", "Unlock"), over the credentials
// vectors' device list with the file's own hosts, and r9-vectors-push-hint's
// cred part: the same checks as Kotlin and Swift.
const cq = JSON.parse(readFileSync(join(fixturesDir, "credentials", "cred-requests-v1.json"), "utf8"));
const cqLog = m.MembershipLog.verify(credList.account_id, credList.genesis_hash,
  [...credList.entries, ...cq.inputs.entries].map(str),
  { wallMs: credList.now.wall_ms, monoMs: credList.now.mono_ms, bootId: credList.now.boot_id });
// What `read` makes of the case's JSON: its value, or undefined once the
// refusal's reason is the case's.
const cqRead = (c, read) => {
  let got;
  try {
    got = read(c.json);
  } catch (e) {
    eq([e.code, e.detail], ["malformed", c.expect.refused], c.name);
    return undefined;
  }
  eq(c.expect, { accepted: true }, c.name);
  return got;
};
// The host's message is the case's but for its fresh id.
const cqSame = (c, message) => {
  const [got, want] = [JSON.parse(message), JSON.parse(c.json)];
  eq(got.data.id !== want.data.id, true, c.name);
  got.data.id = want.data.id;
  same(got, want, c.name);
};
const cqProof = (p) =>
  p.kind === "fingerprint" ? { type: p.kind, value: p.value } : { type: p.kind, sig: new Uint8Array(Buffer.from(p.sig, "base64")) };
check("credential requests: the access requests, read and written", () => {
  for (const c of cq.requests) {
    const request = cqRead(c, m.credRequestRead);
    if (request === undefined) continue;
    eq(request.expiresAt - request.createdAt, 86400000, c.name);
    eq(m.credRequestJson(request), c.json, c.name);
  }
});
check("credential requests: the host.creds messages both ways", () => {
  const fromHost = {
    cred_requests_result: [m.credRequestsResultRead, (r) => m.credRequestsResultMessage(r.re, r.requests)],
    cred_answer_result: [m.credAnswerResultRead, (r) => m.credAnswerResultMessage(r.re, r.requestId, r.outcome)],
    host_lock_result: [m.hostLockResultRead, (r) => m.hostLockResultMessage(r.re, BigInt(r.counter))],
  };
  for (const c of cq.messages) {
    if (c.to === "client") {
      const [read, write] = fromHost[c.op];
      const result = cqRead(c, read);
      if (result !== undefined) cqSame(c, write(result));
      continue;
    }
    const request = cqRead(c, m.credsRequestRead);
    if (request === undefined) continue;
    const { data } = JSON.parse(c.json);
    eq([request.type, request.id], [data.op, data.id], c.name);
    if (data.op === "cred_answer") eq([request.requestId, request.answer], [data.request_id, data.answer], c.name);
    if (data.op === "host_lock") {
      eq([request.lock.statement, request.lock.signature].map((b) => Buffer.from(b).toString("base64")),
        [data.lock.statement, data.lock.signature], c.name);
    }
  }
});
check("unlock: what an unlock_pending says of itself", () => {
  for (const c of cq.asks) {
    const pending = cqRead(c, m.unlockPendingRead);
    if (pending === undefined) continue;
    const { ask } = JSON.parse(c.json).data;
    eq([pending.ask.by.type, pending.ask.by.sessionId ?? null],
      [ask.by, ask.session_id ?? null], c.name);
    eq(str(pending.ask.machine ?? null), str(ask.machine ? cqProof(ask.machine) : null), c.name);
    cqSame(c, m.unlockPendingMessage(pending.re, pending.unlockId, pending.request, pending.signature, pending.ask));
  }
});
check("unlock: the machine proofs", () => {
  for (const c of cq.machine_proofs) {
    const proof = cqProof(c.proof);
    const verify = () => m.verifyMachineProof(cqLog, c.host_id, c.request_hash, proof);
    if (c.expect.accepted) verify();
    else eq(custody(verify).code, c.expect.refused, c.name);
    if (c.key_signature === undefined) continue;
    eq(hex(m.machineProofInput(cq.inputs.account, c.host_id, c.request_hash)), c.input, c.name);
    // The hardware key's own signature has a high S; the proof's is low.
    eq(m.machineProofSigned(c.proof.kind, unhex(c.key_signature)), proof, c.name);
  }
  throwsCode(() => m.verifyMachineProof(cqLog, "host-tpm", "ab".repeat(32), { type: "tpm2", sig: new Uint8Array(63) }), "malformed");
});
check("unlock: automatic unlock, and its grant that asks nobody", () => {
  const manager = hl.inputs.signers.find((k) => k.device_id === "mgr-1");
  const store = new m.SoftwareKeyStore();
  store.insertP256("mgr-1/auth", unhex(manager.secret));
  let released = 0;
  for (const c of cq.auto.cases) {
    const pending = m.unlockPendingRead(c.pending);
    const { evidence } = c;
    const given = {
      ownChannel: evidence.own_channel,
      lock: evidence.lock ? { type: "statement", signed: credSigned(evidence.lock) } : { type: "has_none" },
      highestSeen: BigInt(evidence.highest_seen),
      sameNetwork: evidence.same_network,
      onlyLink: evidence.only_link,
    };
    const run = (sent = given) => m.unlockCheckRequestAuto(cqLog, c.custodian, c.held === null ? undefined : cq.auto.copies[c.held],
      pending.request, pending.signature, c.now, pending.ask, sent);
    if (c.name === "a_host_with_no_statement_and_none_seen") {
      // Only the Station's answer says that it has none.
      const { lock, ...unread } = given;
      for (const wrong of [unread, { ...given, lock: undefined }, { ...given, lock: null }]) throwsCode(() => run(wrong), "malformed");
    }
    if (c.expect.refused !== undefined) {
      const refusal = custody(() => run());
      eq([refusal.code, refusal.denied.code], [c.expect.refused, c.expect.refused], c.name);
      continue;
    }
    const decided = run();
    if (c.expect.condition !== undefined) {
      eq(decided, { type: "ask_person", condition: c.expect.condition, reason: c.expect.reason }, c.name);
      continue;
    }
    eq([decided.type, c.expect.released], ["release", true], c.name);
    eq(decided.checked.verdict().type, "auto_release", c.name);
    eq(decided.checked.mode() ?? null, null, c.name);
    const request = new m.UnlockGrantRequest(cqLog, decided.checked, unhex(cq.auto.storage_key), c.now, "mgr-1/auth");
    const sr = request.signRequest();
    eq([sr.purpose, sr.freshConfirmation, request.confirmations()], ["unlock_grant_routine", false, []], c.name);
    const grant = m.signUnlockGrant(store, request, [], cqLog, c.now);
    eq(m.unlockCheckGrant(cqLog, grant, pending.request, cq.inputs.account, "host-tpm").signer(), "mgr-1", c.name);
    released += 1;
  }
  eq(released, 4);
});
check("lock states: read and written", () => {
  for (const c of cq.states) {
    const state = cqRead(c, m.credStateRead);
    if (state === undefined) continue;
    const wire = JSON.parse(c.json);
    eq([state.state.type, state.cause, state.since, state.lock], [wire.state, wire.cause, wire.since, wire.lock], c.name);
    eq([state.state.sessions ?? null, state.by ?? null], [wire.sessions ?? null, wire.by ?? null], c.name);
    eq(state.defaults.map((d) => [d.service, d.reference, d.scope.groupId ?? null, d.scope.sessionId ?? null]),
      wire.defaults.map((d) => [d.service, d.ref, d.group_id ?? null, d.session_id ?? null]), c.name);
    eq(state.tools && [state.tools.version, state.tools.missing], wire.tools ? [wire.tools.version, wire.tools.missing] : null, c.name);
    eq(m.credStateJson(state), c.json, c.name);
  }
});
check("cred_requested hints: verify, open, acks, refusals and the other kinds", () => {
  const hints = push.cred_requested;
  const at = push.verifier_now;
  const store = new m.SoftwareKeyStore();
  for (const device of ["dev-mac", "dev-phone"]) store.insertX25519(`${device}/enc`, unhex(push.recipient_secrets[device]));
  const read = (h, now, verifier) => m.verifyCredRequestHint(str(h), logL(), now, verifier);
  hints.forEach((h, i) => {
    read(h, at, "relay");
    const hint = read(h, at, "client");
    hint.checkSealed();
    eq(hint.ackJson(), kcanon(push.cred_requested_acks[i]));
    eq(hint.expiresAt() - hint.createdAt(), 900000);
    eq(hint.request().requestId, h.body.request_id);
    const state = hint.state();
    if (state.type === "open") {
      const request = hint.open(store, `${state.deviceId}/enc`, state.deviceId);
      eq(m.credRequestJson(request), push.cred_requested_details[i].plain_jcs);
      const other = state.deviceId === "dev-mac" ? "dev-phone" : "dev-mac";
      throwsCode(() => hint.open(store, `${other}/enc`, other), "malformed");
    } else {
      eq([state.reason, state.resolvedAt], [h.body.reason, h.body.resolved_at]);
    }
    for (const verify of [m.verifyPushHint, m.verifyUnlockHint, m.verifyKeyHint]) {
      throwsCode(() => verify(str(h), logL(), at, "client"), "malformed");
    }
  });
  for (const c of push.cred_requested_invalid) {
    for (const field of ["client", "relay"]) {
      const book = new m.PushHintBook();
      for (const i of c.book) book.offerCredRequest(read(hints[i], c.now, field));
      let got = "accepted";
      try {
        book.offerCredRequest(read(c.hint, c.now, field));
      } catch (e) {
        got = e.code;
      }
      eq(got, c[field], `${c.name} (${field})`);
    }
  }
  for (const c of push.cred_cross_kind) {
    if (c.verifier === "cred") throwsCode(() => read(push[c.from][c.index], at, "client"), c.code);
  }
  for (const c of push.cred_requested_invalid_acks) throwsCode(() => m.pushAckMessage([str(c.ack)]), "malformed");
  const book = new m.PushHintBook();
  const about = read(hints[0], at, "client").request();
  const offer = (i) => book.offerCredRequest(read(hints[i], at, "client"));
  eq([offer(0), offer(0), book.isCredRequestResolved(about)], ["accepted", "idempotent", false]);
  eq([offer(3), book.isCredRequestResolved(about), offer(1)], ["accepted", true, "ignored_after_resolved"]);
});

// ------------------------------- the field seal and a group's repos document
const pr = JSON.parse(readFileSync(join(fixturesDir, "groups", "group-repos-v1.json"), "utf8"));
const prK = (kid) => unhex(pr.inputs.k[kid].secret);
function refusal(kind, f) {
  try {
    f();
  } catch (e) {
    eq(e.kind, kind, `${e.code}/${e.detail}`);
    return [e.code, e.detail];
  }
  throw new Error(`expected a ${kind} refusal`);
}
check("group repos: the field seals, both ways", () => {
  for (const c of pr.field_seals) {
    const plain = unhex(c.plain);
    eq(m.fieldSealWithNonce(c.kid, unhex(c.key), c.record, c.field, plain, unhex(c.nonce)), c.text, c.name);
    const fresh = m.fieldSeal(c.kid, unhex(c.key), c.record, c.field, plain);
    for (const text of [c.text, fresh]) {
      eq(hex(m.fieldOpen(c.kid, unhex(c.key), c.record, c.field, text)), c.plain, c.name);
      if (text !== "") eq(m.fieldKid(text), c.kid);
    }
  }
});
check("group repos: a field that doesn't open", () => {
  for (const c of pr.field_open_refused) {
    eq(refusal("field", () => m.fieldOpen(c.kid, prK(c.kid), c.record, c.field, c.text))[0], c.code, c.name);
  }
  eq(refusal("field", () => m.fieldSeal("0123abcd", new Uint8Array(31), "r", "f", utf8("x")))[0], "bad_key");
  eq(refusal("field", () => m.fieldSeal("0123ABCD", new Uint8Array(32), "r", "f", utf8("x")))[0], "bad_kid");
});
check("group repos: documents built, read, hashed, sealed and opened", () => {
  for (const c of pr.documents) {
    const made = m.groupReposBuildWithSalt(c.group_id, unhex(c.salt), c.repos);
    eq(hex(made.document), hex(utf8(c.document)), c.name);
    eq([made.groupId, made.repos, made.labels, made.reposHash], [c.group_id, c.keys, c.labels, c.repos_hash]);
    eq(m.groupReposHash(utf8(c.document)), c.repos_hash);
    const built = m.groupReposBuild(c.group_id, c.repos);
    eq([built.repos, built.labels], [c.keys, c.labels]);
    eq(built.reposHash !== c.repos_hash, true, "a fresh salt");
    for (const [kid, sealed] of Object.entries(c.sealed)) {
      eq(m.groupReposSealWithNonce(kid, prK(kid), made.document, unhex(sealed.nonce)), sealed.text, c.name);
      for (const text of [sealed.text, m.groupReposSeal(kid, prK(kid), made.document)]) {
        eq(hex(m.groupReposOpen(kid, prK(kid), c.group_id, text)), hex(made.document));
      }
    }
  }
  for (const c of pr.remotes) {
    const key = m.repoKeyOfRemote(c.remote);
    eq(key ?? null, c.key, c.remote);
    if (key !== undefined) eq(m.groupReposBuild(pr.documents[0].group_id, [key]).repos, [c.key]);
  }
  for (const c of pr.reads) {
    const got = m.groupReposRead(utf8(c.document));
    eq(hex(got.document), hex(utf8(c.document)), c.name);
    eq([got.groupId, got.repos, got.labels, got.reposHash], [c.group_id, c.keys, c.labels, c.repos_hash]);
  }
});
check("group repos: documents the builder and the reader refuse", () => {
  for (const c of pr.build_refused) {
    eq(refusal("repos", () => m.groupReposBuildWithSalt(c.group_id, unhex(c.salt), c.repos)), [c.code, c.reason], c.name);
  }
  for (const c of pr.read_refused) {
    eq(refusal("repos", () => m.groupReposRead(utf8(c.document))), [c.code, c.reason], c.name);
  }
  for (const c of pr.read_refused_bytes) {
    eq(refusal("repos", () => m.groupReposRead(unhex(c.document_hex))), [c.code, c.reason], c.name);
  }
  for (const c of pr.padded.cases) {
    const bytes = utf8(pr.padded.document.padEnd(c.bytes, " "));
    eq(m.groupReposHash(bytes), c.repos_hash);
    if (c.code === null) eq(m.groupReposRead(bytes).reposHash, c.repos_hash);
    else eq(refusal("repos", () => m.groupReposRead(bytes)), [c.code, c.reason]);
  }
});
check("group repos: an opened document accepted for its entry, in order", () => {
  for (const c of pr.acceptance) {
    const accept = () => m.groupReposAccept(utf8(c.document), c.entry.repos_hash, c.entry.id);
    if (c.code === null) eq(accept().reposHash, c.entry.repos_hash, c.name);
    else eq(refusal("repos", accept), [c.code, c.reason], c.name);
  }
  eq(refusal("invalid", () => m.groupReposAccept(utf8("{}"), "AB", ""))[0], "malformed");
});

// session_groups of host-work/requests-v1.json (groups.md §4): which
// groups match a session, and which one it belongs to.
check("session groups: the matches and the session's group", () => {
  const { groups: list, documents: texts, cases } = requests.session_groups;
  const groups = list.map(({ repos_hash: reposHash, ...p }) => ({ ...p, reposHash }));
  const documents = texts.map((t) => utf8(t));
  eq(cases.length, 17);
  for (const c of cases) {
    const matches = m.matchingGroups(groups, documents, c.host_id, c.repo_key ?? undefined);
    eq(matches.map((p) => p.id), c.matches, c.name);
    eq(m.sessionGroup(matches, c.named ?? undefined)?.id ?? null, c.group_id, c.name);
  }
  eq(refusal("repos", () => m.matchingGroups(groups, [utf8("{}")], "h", undefined))[0], "malformed");
});

// ---------------------------------------------- memory, skill and vault rows
const rw = JSON.parse(readFileSync(join(fixturesDir, "rows", "rows-v1.json"), "utf8"));
const rwKid = rw.inputs.kid;
const rwK = (kid = rwKid) => unhex(rw.inputs.k[kid].secret);
const rowRefused = (f, code, what) => eq(refusal("field", f)[0], code, what);
// A freshly sealed text, opened as the record and field of a listed one.
const boundAs = (text, listed) => eq(hex(m.fieldOpen(rwKid, rwK(), listed.record, listed.field, text)), listed.plain_hex);
check("rows: the four scope fields, built, read and refused", () => {
  for (const c of rw.scopes) {
    const { scope, host, group } = c.scope;
    const built = {
      global: () => m.rowScopeGlobal(),
      host: () => m.rowScopeHost(host),
      group: () => m.rowScopeGroup(group),
      repo: () => m.rowScopeRepo(rwKid, rwK(), c.repo_key),
    }[scope]();
    same(built, c.scope, c.name);
    m.rowScopeCheck(c.scope);
  }
  for (const c of rw.scopes_refused) {
    rowRefused(() => m.rowScopeCheck(c.scope), "bad_row", c.name);
    rowRefused(() => m.factSeal(rwKid, rwK(), "mem-1", c.scope, "text"), "bad_row", c.name);
  }
  for (const key of rw.repo_keys_refused) rowRefused(() => m.rowScopeRepo(rwKid, rwK(), key), "bad_row", key);
  rowRefused(() => m.rowScopeRepo(rwKid, new Uint8Array(31), "github.com/a/b"), "bad_key");
});
check("rows: a fact, sealed, hashed and opened", () => {
  const c = rw.fact;
  eq(m.factOpen(rwKid, rwK(), c.id, c.sealed.text), c.content);
  const sealed = m.factSeal(rwKid, rwK(), c.id, c.scope, c.content);
  same(sealed.scope, c.scope);
  eq(sealed.contentHash, c.content_hash);
  boundAs(sealed.content, c.sealed);
  rowRefused(() => m.factSeal(rwKid, rwK(), c.id, c.scope, ""), "bad_row");
});
check("rows: a skill version, sealed, hashed and opened", () => {
  const c = rw.skill;
  const plain = c.files.map((f) => ({ path: f.path, bytes: unhex(f.bytes_hex) }));
  const seal = (files) => m.skillSeal(rwKid, rwK(), c.scope, c.skill, c.version, files);
  const sealed = seal(plain);
  eq(sealed.contentHash, c.content_hash);
  const listed = Object.fromEntries(c.files.map((f) => [f.sealed_path.text, f.sealed_file.text]));
  for (const files of [listed, sealed.files]) {
    eq(Object.values(files).filter((text) => text === "").length, 1, "the empty file");
    const opened = m.skillOpen(rwKid, rwK(), c.scope, c.skill, c.version, files);
    eq(opened.map((f) => [f.path, hex(f.bytes)]), c.files.map((f) => [f.path, f.bytes_hex]));
  }
  for (const r of rw.skills_refused) {
    rowRefused(() => m.skillOpen(r.kid, rwK(r.kid), r.scope, r.skill, r.version, r.files), r.code, r.name);
  }
  for (const r of rw.skill_seals_refused) {
    rowRefused(() => seal(r.paths.map((path) => ({ path, bytes: utf8("text") }))), "bad_row", r.name);
  }
});
check("rows: a vault", () => {
  const c = rw.vault;
  eq(m.vaultSummaryOpen(rwKid, rwK(), c.id, c.summary.sealed.text), c.summary.plain);
  boundAs(m.vaultSummarySeal(rwKid, rwK(), c.id, c.summary.plain), c.summary.sealed);
  for (const entry of c.entries) {
    eq(m.vaultEntryOpen(rwKid, rwK(), c.id, entry.sealed.text), entry.plain);
    boundAs(m.vaultEntrySeal(rwKid, rwK(), c.id, entry.plain), entry.sealed);
  }
  const open = { fact: m.factOpen, summary: m.vaultSummaryOpen, entry: m.vaultEntryOpen };
  for (const c of rw.texts_refused) rowRefused(() => open[c.row](c.kid, rwK(c.kid), c.id, c.text), c.code, c.name);
});
check("rows: a stored row, sealed again under a new account key", () => {
  const { kids, repo_keys: repoKeys } = rw.reseal;
  const held = kids.map((kid) => ({ kid, k: rwK(kid) }));
  const reseal = {
    facts: (keys, { content_hash: contentHash, ...row }) => m.factReseal(keys, rwKid, repoKeys, { ...row, contentHash }),
    skills: (keys, { content_hash: contentHash, skill: name, ...row }) =>
      m.skillReseal(keys, rwKid, repoKeys, { ...row, name, contentHash }),
    vaults: (keys, { entries, ...row }) =>
      m.vaultReseal(keys, rwKid, repoKeys, { ...row, entries: entries.map(({ entry_no: entryNo, ...e }) => ({ entryNo, ...e })) }),
  };
  // A body's sealed texts, opened, in place of them.
  const opened = {
    facts: (row, b) => ({ ...b, content: m.factOpen(rwKid, rwK(), row.id, b.content) }),
    skills: (row, b) => {
      const scope = { scope: b.scope, host: b.host, group: b.group, repo: b.repo };
      const files = m.skillOpen(rwKid, rwK(), scope, b.name, b.version, b.files);
      return { ...b, files: files.map((f) => [f.path, hex(f.bytes)]) };
    },
    vaults: (row, b) => ({
      ...b,
      summary: m.vaultSummaryOpen(rwKid, rwK(), row.id, b.summary),
      entries: b.entries.map((e) => ({ ...e, content: m.vaultEntryOpen(rwKid, rwK(), row.id, e.content) })),
    }),
  };
  for (const kind of ["facts", "skills", "vaults"]) {
    for (const c of rw.reseal[kind]) {
      const run = () => reseal[kind](held, c.row);
      if (c.gives === "refused") {
        rowRefused(run, c.code, c.name);
        continue;
      }
      const got = run();
      eq(got.type, c.gives, c.name);
      if (c.body) same(opened[kind](c.row, JSON.parse(got.body)), opened[kind](c.row, c.body), c.name);
    }
    for (const [keys, code] of [
      [[...held, { kid: "0123abcd", k: new Uint8Array(31) }], "bad_key"],
      [[...held, { kid: kids[0], k: new Uint8Array(32) }], "key_conflict"],
      [held.filter(({ kid }) => kid !== rwKid), "unavailable_kid"],
    ]) {
      rowRefused(() => reseal[kind](keys, rw.reseal[kind][0].row), code, kind);
    }
  }
});

console.log(`wasm conformance: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`FAIL ${f}`);
process.exit(failures.length === 0 ? 0 : 1);
