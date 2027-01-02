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
// (fixtures/session/load-v1.json), the identity vectors
// (fixtures/session/identity-v1.json), the account Credentials vectors
// (fixtures/credentials/credentials-v1.json), the host lock vectors
// (fixtures/credentials/host-lock-v1.json), the credential request vectors
// (fixtures/credentials/cred-requests-v1.json), the unlock custody vectors
// (fixtures/custody/custody-v1.json), the K rotation v2 vectors
// (fixtures/keys/keys-v1.json), the group repos document vectors
// (fixtures/groups/group-repos-v1.json) and the memory, skill and vault
// row vectors (fixtures/rows/rows-v1.json) run through the Swift binding, the
// same checks as the Kotlin
// (bindings/kotlin/Conformance.kt) and WASM (bindings/js/conformance.mjs)
// runs. ATEM_FIXTURES names the fixtures directory.
import CryptoKit
import Foundation
import XCTest
@testable import AtemClient

private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

private func unhex(_ s: String) -> Data {
    var out = Data(capacity: s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}

private func b64u(_ s: String) -> Data {
    var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while t.count % 4 != 0 { t += "=" }
    return Data(base64Encoded: t)!
}

private func b64uString(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

private func utf8(_ s: String) -> Data { Data(s.utf8) }

private func sha256Hex(_ text: String) -> String { hex(Data(SHA256.hash(data: Data(text.utf8)))) }

// A tag's 60 bits as written (XXXX-XXXX-XXXX, Crockford base32).
private func tagBitsOf(_ tag: String) -> UInt64 {
    let crockford = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    return tag.filter { $0 != "-" }.reduce(UInt64(0)) { bits, c in (bits << 5) | UInt64(crockford.firstIndex(of: c)!) }
}

// The lines of a text (a line ends at LF, CR, VT, FF, NEL, U+2028 or U+2029,
// taken per scalar: Swift's own Character view joins CR LF) without the `|`s
// each starts with: what the marker check is given, as the escaping does.
private func linesWithoutLeadingBars(_ text: String) -> [String] {
    var lines: [String] = []
    var current = String.UnicodeScalarView()
    var leading = true
    for c in text.unicodeScalars {
        switch c.value {
        case 0x0A, 0x0D, 0x0B, 0x0C, 0x85, 0x2028, 0x2029:
            lines.append(String(current))
            current = String.UnicodeScalarView()
            leading = true
        case 0x7C where leading:
            break
        default:
            leading = false
            current.append(c)
        }
    }
    lines.append(String(current))
    return lines
}

// `rendered` with `old` swapped for `fresh` at the start of every line (a
// line ends at "\n" only), byte for byte: Swift's String equality is
// canonical equivalence, so what is compared is UTF-8.
private func retagged(_ rendered: String, from old: String, to fresh: String) -> [UInt8] {
    let bytes = Array(rendered.utf8)
    let oldBytes = Array(old.utf8)
    let freshBytes = Array(fresh.utf8)
    var out: [UInt8] = []
    var atLineStart = true
    var i = 0
    while i < bytes.count {
        if atLineStart && bytes[i...].starts(with: oldBytes) {
            out.append(contentsOf: freshBytes)
            i += oldBytes.count
            atLineStart = false
        } else {
            out.append(bytes[i])
            atLineStart = bytes[i] == 0x0A
            i += 1
        }
    }
    return out
}

private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
private func a(_ v: Any?) -> [Any] { v as! [Any] }
private func s(_ v: Any?) -> String { v as! String }
private func u(_ v: Any?) -> UInt64 { (v as! NSNumber).uint64Value }
private func js(_ v: Any) -> String {
    String(data: try! JSONSerialization.data(withJSONObject: v, options: [.fragmentsAllowed]), encoding: .utf8)!
}

// JSON with sorted keys, to compare two values whatever their key order.
private func canon(_ v: Any) -> String {
    String(data: try! JSONSerialization.data(withJSONObject: v, options: [.fragmentsAllowed, .sortedKeys]), encoding: .utf8)!
}

// P-256's order n and n / 2, big-endian.
private let p256N: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51]
private let p256HalfN: [UInt8] = [0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8]

// A P-256 r‖s with S low (n − s when s > n / 2), as a report carries it.
private func lowS(_ sig: Data) -> Data {
    let r = [UInt8](sig.prefix(32))
    let s = [UInt8](sig.suffix(32))
    if !p256HalfN.lexicographicallyPrecedes(s) { return sig }
    var out = [UInt8](repeating: 0, count: 32)
    var borrow = 0
    for i in stride(from: 31, through: 0, by: -1) {
        var d = Int(p256N[i]) - Int(s[i]) - borrow
        borrow = d < 0 ? 1 : 0
        if d < 0 { d += 256 }
        out[i] = UInt8(d)
    }
    return Data(r + out)
}

private struct Failure: Error, CustomStringConvertible {
    let description: String
}

// How the vector files are decoded. Apple's JSONSerialization builds each
// string value through NSString, which takes a U+FEFF that starts the value
// for a byte order mark and drops it: a vector text such as
// "\u{FEFF}[atem] byte order mark" would reach the binding without its first
// scalar (the binding itself keeps it: UniFFI lowers and lifts strings as
// plain UTF-8). So every U+FEFF in a file (the bytes EF BB BF, or a \uFEFF
// escape) is swapped for U+E000 before parsing, a private-use scalar the
// vector files never contain (a file that does is refused), and swapped back
// in the decoded strings and keys by Swift's own String, which keeps it. A
// file without a U+FEFF is parsed as it is.
private func decodeVectors(_ data: Data) throws -> Any {
    let bytes = [UInt8](data)
    var swapped: [UInt8] = []
    swapped.reserveCapacity(bytes.count)
    var found = false
    var i = 0
    while i < bytes.count {
        let b = bytes[i]
        if b == 0xEF, i + 2 < bytes.count, bytes[i + 1] == 0xBB, bytes[i + 2] == 0xBF {
            swapped += [0xEE, 0x80, 0x80]
            found = true
            i += 3
        } else if b == 0xEE, i + 2 < bytes.count, bytes[i + 1] == 0x80, bytes[i + 2] == 0x80 {
            throw Failure(description: "a vector file holds U+E000, the stand-in for U+FEFF")
        } else if b == 0x5C, i + 1 < bytes.count {
            // A backslash and the byte it escapes (an escaped backslash is no
            // start of an escape); \uFEFF in either case.
            if bytes[i + 1] == 0x75, i + 5 < bytes.count,
               (bytes[i + 2] | 0x20) == 0x66, (bytes[i + 3] | 0x20) == 0x65,
               (bytes[i + 4] | 0x20) == 0x66, (bytes[i + 5] | 0x20) == 0x66 {
                swapped += [0xEE, 0x80, 0x80]
                found = true
                i += 6
            } else {
                swapped += [b, bytes[i + 1]]
                i += 2
            }
        } else {
            swapped.append(b)
            i += 1
        }
    }
    let parsed = try JSONSerialization.jsonObject(with: Data(swapped))
    return found ? restoringBOM(parsed) : parsed
}

private func restoringBOM(_ v: Any) -> Any {
    switch v {
    case let text as String:
        return restoringBOM(inString: text)
    case let object as [String: Any]:
        var out: [String: Any] = [:]
        for (key, value) in object { out[restoringBOM(inString: key)] = restoringBOM(value) }
        return out
    case let array as [Any]:
        return array.map { restoringBOM($0) }
    default:
        return v
    }
}

private func restoringBOM(inString text: String) -> String {
    let standIn: Unicode.Scalar = "\u{E000}"
    let bom: Unicode.Scalar = "\u{FEFF}"
    guard text.unicodeScalars.contains(standIn) else { return text }
    var scalars = String.UnicodeScalarView()
    for c in text.unicodeScalars { scalars.append(c == standIn ? bom : c) }
    return String(scalars)
}

private func eq<T: Equatable>(_ a: T, _ b: T, _ what: String = "") throws {
    if a != b { throw Failure(description: "\(what) expected <\(b)> got <\(a)>") }
}

func codeOf(_ e: AtemError) -> (String, String?) {
    switch e {
    case let .Invalid(code, detail): return (code, detail)
    case let .Membership(code, detail, _): return (code, detail)
    case let .Channel(code, detail): return (code, detail)
    case let .Refused(code, detail, _, _): return (code, detail)
    case let .BadWelcome(check): return ("bad_welcome", check)
    case let .Request(detail): return ("request", detail)
    case let .Restore(code, detail): return (code, detail)
    case let .Publish(code, detail): return (code, detail)
    case let .Push(code, detail): return (code, detail)
    case let .Stored(code, detail): return (code, detail)
    case let .Report(code, detail): return (code, detail)
    case let .Credential(code, detail): return (code, detail)
    case let .Custody(code, detail, _): return (code, detail)
    case let .Keys(code, detail): return (code, detail)
    case let .Field(code, detail): return (code, detail)
    case let .Repos(code, detail): return (code, detail)
    case let .State(detail): return ("state", detail)
    }
}

private func throwsCode(_ code: String, _ f: () throws -> Void) throws {
    do {
        try f()
    } catch let e as AtemError {
        let (c, d) = codeOf(e)
        if c == code || d == code { return }
        throw Failure(description: "expected \(code), got \(c)/\(d ?? "")")
    }
    throw Failure(description: "expected \(code), nothing thrown")
}

final class ConformanceTests: XCTestCase {
    private var passed = 0
    private var failures: [String] = []

    private func check(_ name: String, _ f: () throws -> Void) {
        do {
            try f()
            passed += 1
        } catch {
            failures.append("\(name): \(error)")
        }
    }

    func testSharedVectors() throws {
        let dir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ATEM_FIXTURES"]
            ?? "../../../designs/protocol/fixtures")
        func load(_ name: String) throws -> [String: Any] {
            o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("\(name).json"))))
        }
        let enc = try load("r9-vectors-encoding")
        let keys = o(try load("r9-vectors-keys")["keys"])
        let mlog = try load("r9-vectors-membership-log")
        let rec = try load("r9-vectors-recovery")
        let hs = try load("r9-vectors-channel-handshake")
        let grant = try load("r9-vectors-browser-grant")
        let push = try load("r9-vectors-push-hint")
        func key(_ name: String, _ part: String) -> [String: Any] { o(o(keys[name])[part]) }

        let account = s(mlog["account_id"])
        let genesis = s(mlog["genesis_hash"])
        let vectors = a(mlog["log"]).map(o) + a(mlog["others"]).map(o)
        var byLabel: [String: [String: Any]] = [:]
        for v in vectors { byLabel[s(v["label"])] = v }
        func entry(_ label: String) -> String { js(byLabel[label]!["entry"]!) }
        let l = a(mlog["log"]).map { js(o($0)["entry"]!) }
        let now = HostClock(wallMs: 1_793_264_001_000, monoMs: 1000, bootId: "boot-1")
        func logL() throws -> MembershipLog { try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l, now: now) }
        let mhead = o(mlog["head"])
        let mlogHead = LogHead(seq: u(mhead["seq"]), hash: s(mhead["hash"]))
        func hash(_ label: String) -> String { s(byLabel[label]!["entry_hash"]) }

        // ------------------------------------------------------------ encoding
        let enc0 = o(a(enc["enc"])[0])
        check("enc fields") { try eq(hex(encodeFields(fields: a(enc0["fields_utf8"]).map { utf8(s($0)) })), s(enc0["hex"])) }
        check("enc u64") { try eq(hex(encodeFields(fields: [unhex("0000000000000006")])), s(o(a(enc["enc"])[1])["hex"])) }
        let jcs0 = o(a(enc["jcs"])[0])
        check("jcs") { try eq(try canonicalJson(json: s(jcs0["input"])), s(jcs0["jcs"])) }
        check("jcs refuses duplicates and floats") {
            try throwsCode("not_strict_json") { _ = try canonicalJson(json: "{\"a\":1,\"a\":2}") }
            try throwsCode("not_strict_json") { _ = try canonicalJson(json: "{\"a\":1.5}") }
        }
        check("p256 low S only") {
            let p = o(enc["p256_low_s"])
            let pub = PublicKeyData(alg: .p256, raw: unhex(s(key(s(p["key"]), "auth")["pub_hex"])))
            try verifyRawSignature(key: pub, message: unhex(s(p["message_hex"])), signature: unhex(s(p["sig_low_s_hex"])))
            try throwsCode("high_s") { try verifyRawSignature(key: pub, message: unhex(s(p["message_hex"])), signature: unhex(s(p["sig_high_s_hex"]))) }
        }
        check("ed25519 strict") {
            let e = o(enc["ed25519_strict"])
            let pub = PublicKeyData(alg: .ed25519, raw: unhex(s(key(s(e["key"]), "host_key")["pub_hex"])))
            try verifyRawSignature(key: pub, message: unhex(s(e["message_hex"])), signature: unhex(s(e["sig_hex"])))
            var bad = unhex(s(e["sig_hex"]))
            bad[63] ^= 1
            try throwsCode("bad_signature") { try verifyRawSignature(key: pub, message: unhex(s(e["message_hex"])), signature: bad) }
        }

        // ---------------------------------------------------------------- keys
        check("test keys: label derivation and public halves") {
            for device in ["dev-mac", "dev-phone", "dev-ipad", "dev-newmac"] {
                for part in ["auth", "enc"] {
                    let k = key(device, part)
                    try eq(hashFields(fields: [utf8("atem-r9-test-key"), utf8("\(device) \(part)")]), s(k["secret_hex"]), "\(device) \(part) label")
                    let store = SoftwareKeyStore()
                    if part == "auth" { try store.insertP256(keyId: "k", secret: unhex(s(k["secret_hex"]))) } else { try store.insertX25519(keyId: "k", secret: unhex(s(k["secret_hex"]))) }
                    try eq(hex(try store.publicKeyOf(keyId: "k").raw), s(k["pub_hex"]), "\(device) \(part) public")
                    try checkPublicKey(key: PublicKeyData(alg: part == "auth" ? .p256 : .x25519, raw: unhex(s(k["pub_hex"]))))
                }
            }
            let store = SoftwareKeyStore()
            try store.insertEd25519(keyId: "h", seed: unhex(s(key("host-a", "host_key")["secret_hex"])))
            try eq(hex(try store.publicKeyOf(keyId: "h").raw), s(key("host-a", "host_key")["pub_hex"]))
            try store.insertEd25519(keyId: "s", seed: unhex(s(key("svc-discord", "auth")["secret_hex"])))
            try eq(hex(try store.publicKeyOf(keyId: "s").raw), s(key("svc-discord", "auth")["pub_hex"]))
        }
        let openDetails = a(push["open_details"]).map(o)
        check("enc_kid") { try eq(try encKid(encKey: PublicKeyData(alg: .x25519, raw: unhex(s(key("dev-phone", "enc")["pub_hex"])))), s(openDetails[0]["enc_kid"])) }

        // ---------------------------------------------------------- membership
        check("log L verifies to its head") { try eq(try logL().head(), mlogHead) }
        check("every entry: jcs, signing input, entry_hash") {
            for v in vectors {
                let label = s(v["label"])
                if label == "K7_current_no_kit_sig" { continue }
                // A set out of order, a body over the size cap: the
                // signed-object parse itself refuses it.
                if let reason = v["reason"] as? String, reason == "array_not_canonical" || reason == "too_large" {
                    try throwsCode(reason) { _ = try signedObjectInfo(json: js(v["entry"]!)) }
                    continue
                }
                // An entry of an action this verifier doesn't know is read
                // by the log alone (designs/groups.md §8).
                if v["hold"] != nil { continue }
                let info = try signedObjectInfo(json: js(v["entry"]!))
                if let j = v["jcs"] { try eq(info.bodyJcs, s(j), "\(label) jcs") }
                if let i = v["signing_input_hex"] { try eq(hex(info.signingInput), s(i), "\(label) input") }
                try eq(info.entryHash, s(v["entry_hash"]), "\(label) hash")
            }
        }
        check("kit current without kit_sig is refused") { try throwsCode("kit_sig_missing") { _ = try signedObjectInfo(json: entry("K7_current_no_kit_sig")) } }
        check("members and hosts of L") {
            let log = try logL()
            let phone = log.member(deviceId: "dev-phone")!
            try eq(phone.kind, "native")
            try eq(phone.status, .active)
            try eq(hex(phone.authKey.raw), s(key("dev-phone", "auth")["pub_hex"]))
            try eq(hex(phone.encKey!.raw), s(key("dev-phone", "enc")["pub_hex"]))
            try eq(log.member(deviceId: "dev-ipad")!.status, .removed)
            try eq(log.member(deviceId: "svc-discord")!.kind, "service")
            try eq(hex(log.host(hostId: "host-a")!.hostKey.raw), s(key("host-a", "host_key")["pub_hex"]))
            try eq(log.host(hostId: "host-a")!.hostTrustGen, 1)
        }
        check("E7 extends L; its hedged retry is the same entry") {
            let log = try logL()
            let r = try log.extend(entries: [entry("E7")], now: now)
            try eq(r.appended, 1)
            try eq(r.stop, nil)
            try eq(r.head.hash, hash("E7"))
            try eq(try signedObjectInfo(json: entry("E7_retry")).entryHash, hash("E7"))
        }
        check("refusals in context") {
            func stop(_ labels: [String]) throws -> CarriageStop? { try logL().evaluate(entries: labels.map(entry), now: now).stop }
            try eq(try stop(["E7", "X8_badsig"]), .invalid(index: 1, code: "bad_signature"))
            guard case .conflict(_, let freeze) = try stop(["C6_mac"]) else { throw Failure(description: "C6_mac") }
            try eq(freeze, "freeze")
            guard case .conflict(_, let ignored) = try stop(["C6_ipad"]) else { throw Failure(description: "C6_ipad") }
            try eq(ignored, "ignored:signer_removed")
            guard case .invalid = try stop(["X7_ipad"]) else { throw Failure(description: "X7_ipad") }
            try eq(try stop(["KB7", "KB8_stale"]), .invalid(index: 1, code: "blob_version_not_increasing"))
            try eq(try stop(["R7_wrong_key"]), .invalid(index: 0, code: "bad_signature"))
        }
        check("a recovery_add waits 24 h on the verifier's clock") {
            let log = try logL()
            try eq(try log.extend(entries: [entry("R7")], now: now).appended, 1)
            let pending = try log.pendingRecovery(now: now)
            try eq(pending.count, 1)
            try eq(pending[0].entryHash, hash("R7"))
            try eq(pending[0].subject, "dev-newmac")
            try eq(pending[0].effectiveAt, now.wallMs + 86_400_000)
            try eq(log.member(deviceId: "dev-newmac")!.status, .pending)
        }
        // A host's refusal of a hello and the next step
        // (r9-vectors-held-tail's hello_refusals; #234 item 2): a busy
        // naming a recovery is a host paired during the account's recovery
        // and waiting for it, .hostWaitsForRecovery(entryHash, effectiveAt
        // on the host's clock), apart from this device's own
        // .waitForRecovery; a busy carrying unknown_action is a host held at
        // an entry of an action its verifier doesn't know
        // (designs/groups.md §8), .hostNeedsUpdate(seq, action); a record
        // the connection wouldn't read throws malformed.
        check("hello refusals: the next step, a waiting host's recovery and a host that needs an update among them") {
            let refusals = a(try load("r9-vectors-held-tail")["hello_refusals"]).map(o)
            try eq(refusals.count, 20)
            func named(_ n: NextStep) -> String {
                switch n {
                case let .hostWaitsForRecovery(entryHash, effectiveAt): return "host_waits_for_recovery \(entryHash) \(effectiveAt)"
                case let .waitForRecovery(entryHash, effectiveAt): return "wait_for_recovery \(entryHash) \(effectiveAt)"
                case let .hostNeedsUpdate(seq, action): return "host_needs_update \(seq) \(action)"
                case let .reconnect(needBefore): return "reconnect \(needBefore.map { String($0) } ?? "null")"
                case .retryLater: return "retry_later"
                case .stop: return "stop"
                }
            }
            var waits = 0
            var updates = 0
            for c in refusals {
                let error = js(o(c["error"]))
                guard let next = c["next"] as? [String: Any] else {
                    try throwsCode("malformed") { _ = try refusedNextStep(errorJson: error) }
                    continue
                }
                var want = s(next["type"])
                switch want {
                case "host_waits_for_recovery", "wait_for_recovery":
                    want += " \(s(next["entry_hash"])) \(u(next["effective_at"]))"
                    if s(next["type"]) == "host_waits_for_recovery" { waits += 1 }
                case "host_needs_update":
                    want += " \(u(next["seq"])) \(s(next["action"]))"
                    updates += 1
                case "reconnect":
                    want += " " + ((next["need_before"] as? NSNumber).map { String($0.uint64Value) } ?? "null")
                default: break
                }
                try eq(named(try refusedNextStep(errorJson: error)), want, s(c["case"]))
            }
            try eq(waits, 2)
            try eq(updates, 3)
        }
        check("the log's durable snapshot restores against the app's anchors") {
            let log = try logL()
            _ = try log.extend(entries: [entry("R7")], now: now)
            let saved = try log.storedJson()
            let later = HostClock(wallMs: now.wallMs + 3_600_000, monoMs: now.monoMs + 3_600_000, bootId: "boot-1")
            let restored = try MembershipLog.fromStored(accountId: account, genesisHash: genesis, storedJson: saved, now: later)
            try eq(restored.head(), log.head())
            try eq(restored.pendingRecovery(now: later)[0].effectiveAt, now.wallMs + 86_400_000, "same boot: from first sight")
            let reboot = HostClock(wallMs: now.wallMs + 7_200_000, monoMs: 500, bootId: "boot-2")
            try eq(try MembershipLog.fromStored(accountId: account, genesisHash: genesis, storedJson: saved, now: reboot).pendingRecovery(now: reboot)[0].effectiveAt, reboot.wallMs + 86_400_000, "another boot: nothing waited was persisted")
            try throwsCode("account_mismatch") { _ = try MembershipLog.fromStored(accountId: "acct-other", genesisHash: genesis, storedJson: saved, now: now) }
            try throwsCode("genesis_mismatch") { _ = try MembershipLog.fromStored(accountId: account, genesisHash: hash("SUB1"), storedJson: saved, now: now) }
            try throwsCode("malformed") { _ = try MembershipLog.fromStored(accountId: account, genesisHash: genesis, storedJson: String(saved.prefix(saved.count / 2)), now: now) }
            let extra = saved.replacingOccurrences(of: "{", with: "{\"extra\":1,", options: [], range: saved.range(of: "{"))
            try throwsCode("stored_invalid") { _ = try MembershipLog.fromStored(accountId: account, genesisHash: genesis, storedJson: extra, now: now) }
        }
        check("a wait-ended decision survives the snapshot") {
            let log = try logL()
            _ = try log.extend(entries: [entry("R7")], now: now)
            let day = HostClock(wallMs: now.wallMs + 86_400_000, monoMs: now.monoMs + 86_400_000, bootId: "boot-1")
            try eq(try log.advance(now: day).isEmpty, false)
            let saved = try log.storedJson()
            try eq(saved.contains("\"reason\":\"wait_ended\""), true)
            let restored = try MembershipLog.fromStored(accountId: account, genesisHash: genesis, storedJson: saved, now: day)
            try eq(restored.member(deviceId: "dev-newmac")!.status, .active)
            try eq(try restored.extend(entries: [entry("N8")], now: day).appended, 1, "N8 relies on the decision")
            let newer = saved.replacingOccurrences(of: "\"v\":1", with: "\"v\":2")
            try throwsCode("unsupported_version") { _ = try MembershipLog.fromStored(accountId: account, genesisHash: genesis, storedJson: newer, now: day) }
        }
        let phoneAuth = key("dev-phone", "auth")
        check("draft + publish reproduces E7 (a Swift signer through the foreign trait)") {
            let log = try logL()
            let e7 = o(o(byLabel["E7"]!["entry"])["body"])
            let body = try log.draftEntry(signer: "dev-phone", signedAt: u(e7["signed_at"]), actionJson: js(["action": "remove", "device_id": s(e7["device_id"])]))
            try eq(body, s(byLabel["E7"]!["jcs"]))
            #if canImport(CryptoKit)
            let phone = CryptoKitKeys()
            try phone.addP256("dev-phone/auth", secret: unhex(s(phoneAuth["secret_hex"])))
            let provider: AppKeyProvider = phone
            #else
            let store = SoftwareKeyStore()
            try store.insertP256(keyId: "dev-phone/auth", secret: unhex(s(phoneAuth["secret_hex"])))
            let provider = store.provider()
            #endif
            var p: EntryPublisher? = EntryPublisher()
            try p!.prepare(log: log, bodyJson: body)
            try eq(p!.preparedJson() != nil, true)
            let req = try p!.sign(provider: provider, keyId: "dev-phone/auth", cosignKit: nil)
            try eq(req.entryHash, hash("E7"))
            try eq(req.expected, mlogHead)
            #if canImport(CryptoKit)
            try eq(phone.requests.count, 1)
            try eq(phone.requests[0].purpose, .remove)
            try eq(phone.requests[0].freshConfirmation, true)
            try eq(phone.requests[0].bodyJson, body)
            #endif
            try verifySignedObject(json: req.entryJson, key: PublicKeyData(alg: .p256, raw: unhex(s(phoneAuth["pub_hex"]))))
            // A restart: the saved state resumes (one append per device, so
            // the old object goes first).
            let saved = p!.preparedJson()!
            p = nil
            let resumed = try EntryPublisher.resume(preparedJson: saved)
            try eq(resumed.outstanding()!.entryHash, req.entryHash)
            try eq(try resumed.replyStored(log: log, now: now), .committed(head: LogHead(seq: 7, hash: hash("E7"))))
            try eq(log.head().seq, 7)
            try eq(resumed.preparedJson(), nil)
        }
        check("a draft the verifier would refuse is refused before signing") {
            try throwsCode("membership_invalid") { _ = try logL().draftEntry(signer: "dev-phone", signedAt: 1, actionJson: "{\"action\":\"remove\"}") }
        }

        check("capacity and the service change guard (D23)") {
            let log = try logL()
            try eq(log.capacity(), CapacityInfo(entries: 6, maxEntries: 1024, members: 3, maxMembers: 256, hosts: 1, maxHosts: 64, level: .ok, entriesLevel: .ok, membersLevel: .ok, hostsLevel: .ok))
            let e5 = o(o(byLabel["E5"]!["entry"])["body"])
            let svc = o(e5["member"])
            let at = u(e5["signed_at"])
            let day: UInt64 = 86_400_000
            func change(_ ops: Any, _ expiresAt: UInt64) -> String {
                var scope = o(svc["scope"])
                scope["ops"] = ops
                return js(["action": "set_roles", "device_id": "svc-discord", "roles": ["service"], "scope": scope, "expires_at": expiresAt] as [String: Any])
            }
            let renew = change(o(svc["scope"])["ops"]!, u(svc["expires_at"]) + day)
            try eq(try log.checkChange(actionJson: renew, nowMs: at + 3_600_000), .serviceChangeTooSoon(lastSignedAt: at, retryAt: at + day), "a renewal within 24 h")
            try eq(try log.checkChange(actionJson: renew, nowMs: at + day), nil, "after 24 h")
            try eq(try log.checkChange(actionJson: change(["view"], u(svc["expires_at"])), nowMs: at + 3_600_000), nil, "narrowing")
            try eq(try log.checkChange(actionJson: "{\"action\":\"remove\",\"device_id\":\"svc-discord\"}", nowMs: at + 3_600_000), nil, "removal")
            let hostKey = o(o(o(o(byLabel["E2"]!["entry"])["body"])["host"])["host_key"])
            let addHost = js(["action": "add_host", "host": ["host_id": "host-b", "host_trust_gen": 1, "host_key": hostKey] as [String: Any]] as [String: Any])
            try eq(try log.checkChange(actionJson: addHost, nowMs: at), nil, "a host with room")
            try throwsCode("membership_invalid") { _ = try log.checkChange(actionJson: "{\"action\":\"remove\"}", nowMs: at) }
        }

        check("check_change keeps a k_backup's listed kids; check_k_backup_prune prunes only the tail (#234)") {
            let log = try logL()
            try eq(try log.extend(entries: [entry("KB7"), entry("KB8")], now: now).appended, 2)
            let kb8Body = o(o(byLabel["KB8"]!["entry"])["body"])
            let kb8 = o(kb8Body["k_backup"])
            let kids = ["7a3c9e10", "b982533d", "1f2e3d4c"]
            try eq(a(kb8["kids"]).map(s), kids)
            func backup(_ list: [String]) -> String {
                var record = kb8
                record["blob_version"] = 5
                record["kids"] = list
                return js(["action": "k_backup", "k_backup": record] as [String: Any])
            }
            let at = u(kb8Body["signed_at"]) + 1
            try eq(try log.checkChange(actionJson: backup(kids), nowMs: at), nil, "the same kids again")
            try eq(try log.checkChange(actionJson: backup(["c0ffee00"] + kids), nowMs: at), nil, "a new current kid")
            try eq(try log.checkChange(actionJson: backup(["b982533d", "1f2e3d4c"]), nowMs: at), .kBackupDropsKid(kid: "7a3c9e10"), "the rollback")
            try eq(try log.checkChange(actionJson: backup(["7a3c9e10", "b982533d"]), nowMs: at), .kBackupDropsKid(kid: "1f2e3d4c"), "a prune not declared")
            try eq(try log.checkChange(actionJson: backup(["b982533d", "7a3c9e10", "1f2e3d4c"]), nowMs: at), .kBackupOlderKidFirst(kid: "b982533d"), "an older kid first")
            try eq(try log.checkChange(actionJson: backup(["7a3c9e10", "1f2e3d4c", "b982533d"]), nowMs: at), .kBackupOutOfOrder(kid: "1f2e3d4c"), "kept kids reordered")
            try eq(try log.checkChange(actionJson: backup(kids + ["c0ffee00"]), nowMs: at), .kBackupOutOfOrder(kid: "c0ffee00"), "a new kid not first")
            try eq(try log.checkKBackupPrune(actionJson: backup(["7a3c9e10", "b982533d"]), nowMs: at, pruned: ["1f2e3d4c"]), nil, "the oldest pruned")
            try eq(try log.checkKBackupPrune(actionJson: backup(["7a3c9e10"]), nowMs: at, pruned: ["b982533d", "1f2e3d4c"]), nil, "every older kid pruned")
            try eq(try log.checkKBackupPrune(actionJson: backup(["7a3c9e10", "1f2e3d4c"]), nowMs: at, pruned: ["b982533d"]), .kBackupPruneNotTrailing(kid: "b982533d"), "not trailing")
            try eq(try log.checkKBackupPrune(actionJson: backup(["b982533d", "1f2e3d4c"]), nowMs: at, pruned: ["7a3c9e10"]), .kBackupPruneNotTrailing(kid: "7a3c9e10"), "never the current kid")
            let remove = "{\"action\":\"remove\",\"device_id\":\"svc-discord\"}"
            try eq(try log.checkKBackupPrune(actionJson: remove, nowMs: at, pruned: []), nil, "another action")
            try eq(try log.checkKBackupPrune(actionJson: remove, nowMs: at, pruned: ["1f2e3d4c"]), .kBackupPruneNotTrailing(kid: "1f2e3d4c"), "another action prunes nothing")
            try eq(try logL().checkChange(actionJson: backup(["b982533d"]), nowMs: at), nil, "the account's first backup")
        }

        check("service builders: add, set_roles, renewal, narrowing (§R9.6)") {
            let log = try logL()
            let e5 = o(o(byLabel["E5"]!["entry"])["body"])
            let svc = o(e5["member"])
            let scope = o(svc["scope"])
            let at = u(e5["signed_at"])
            let exp = u(svc["expires_at"])
            let day: UInt64 = 86_400_000
            let svcKey = PublicKeyData(alg: .ed25519, raw: unhex(s(key("svc-discord", "auth")["pub_hex"])))
            let hosts = a(scope["hosts"]).map(s)
            let ops = a(scope["ops"]).map(s)
            // E5's member, rebuilt from its parts in another order: the vector's bytes.
            let shuffled = ServiceScopeInfo(hosts: hosts, groups: nil, sessions: nil, ops: ops.reversed().filter { $0 != "view" })
            try eq(try serviceAddAction(deviceId: "svc-discord", authKey: svcKey, scope: shuffled, expiresAt: exp, signedAt: at),
                   try canonicalJson(json: js(["action": "add", "member": svc] as [String: Any])))
            try eq(log.serviceGrant(deviceId: "svc-discord"), ServiceGrantInfo(scope: ServiceScopeInfo(hosts: hosts, groups: nil, sessions: nil, ops: ops), expiresAt: exp))
            try eq(log.serviceGrant(deviceId: "dev-phone"), nil)
            let newSvc = try serviceAddAction(deviceId: "svc-new", authKey: svcKey,
                scope: ServiceScopeInfo(hosts: ["host-a"], groups: nil, sessions: ["ses-bbbbbbbbbbbb", "ses-aaaaaaaaaaaa"], ops: ["prompt"]),
                expiresAt: at + 3_600_000, signedAt: at)
            let newScope = o(o(o(try JSONSerialization.jsonObject(with: Data(newSvc.utf8)))["member"])["scope"])
            try eq(a(newScope["ops"]).map(s), ["prompt", "view"])
            try eq(a(newScope["sessions"]).map(s), ["ses-aaaaaaaaaaaa", "ses-bbbbbbbbbbbb"])
            _ = try log.draftEntry(signer: "dev-phone", signedAt: at, actionJson: newSvc)
            try eq(try log.checkChange(actionJson: newSvc, nowMs: at), nil, "an add with room")
            func change(_ o2: [String], _ e: UInt64) throws -> String {
                var sc = scope
                sc["ops"] = o2
                return try canonicalJson(json: js(["action": "set_roles", "device_id": "svc-discord", "roles": ["service"], "scope": sc, "expires_at": e] as [String: Any]))
            }
            let renew = try log.serviceRenewalAction(deviceId: "svc-discord", expiresAt: exp + day, signedAt: at + day)
            try eq(renew, try change(ops, exp + day), "renewal")
            try eq(try log.checkChange(actionJson: renew, nowMs: at + 3_600_000), .serviceChangeTooSoon(lastSignedAt: at, retryAt: at + day), "a renewal is paced")
            let viewOnly = ServiceScopeInfo(hosts: hosts, groups: nil, sessions: nil, ops: ["view"])
            let narrow = try log.serviceNarrowingAction(deviceId: "svc-discord", scope: viewOnly, expiresAt: nil, signedAt: at + 3_600_000)
            try eq(narrow, try change(["view"], exp), "narrowing")
            try eq(try log.checkChange(actionJson: narrow, nowMs: at + 3_600_000), nil, "a narrowing isn't paced")
            try eq(try serviceSetRolesAction(deviceId: "svc-discord", scope: viewOnly, expiresAt: exp, signedAt: at), narrow)
            try throwsCode("not_a_narrowing") { _ = try log.serviceNarrowingAction(deviceId: "svc-discord", scope: ServiceScopeInfo(hosts: hosts, groups: nil, sessions: nil, ops: ["stop", "view"]), expiresAt: nil, signedAt: at) }
            try throwsCode("not_a_narrowing") { _ = try log.serviceNarrowingAction(deviceId: "svc-discord", scope: ServiceScopeInfo(hosts: hosts, groups: nil, sessions: nil, ops: ops), expiresAt: nil, signedAt: at) }
            try throwsCode("not_a_renewal") { _ = try log.serviceRenewalAction(deviceId: "svc-discord", expiresAt: exp, signedAt: at) }
            try throwsCode("not_a_service") { _ = try log.serviceRenewalAction(deviceId: "dev-phone", expiresAt: exp + day, signedAt: at) }
            try throwsCode("bad_scope") { _ = try serviceSetRolesAction(deviceId: "svc-discord", scope: ServiceScopeInfo(hosts: [], groups: nil, sessions: nil, ops: ["view"]), expiresAt: exp, signedAt: at) }
            try throwsCode("bad_scope") { _ = try serviceSetRolesAction(deviceId: "svc-discord", scope: ServiceScopeInfo(hosts: ["host-a"], groups: nil, sessions: nil, ops: ["fly"]), expiresAt: exp, signedAt: at) }
            try throwsCode("service_expiry") { _ = try serviceSetRolesAction(deviceId: "svc-discord", scope: ServiceScopeInfo(hosts: ["host-a"], groups: nil, sessions: nil, ops: []), expiresAt: at + 90 * day + 1, signedAt: at) }
            try throwsCode("wrong_alg") { _ = try serviceAddAction(deviceId: "svc-x", authKey: PublicKeyData(alg: .x25519, raw: unhex(s(key("dev-phone", "enc")["pub_hex"]))), scope: ServiceScopeInfo(hosts: ["host-a"], groups: nil, sessions: nil, ops: []), expiresAt: at, signedAt: at) }
        }
        // r9_svc vectors: atem-client's own file (crates/atem-client/vectors).
        let svcFp = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("../../../crates/atem-client/vectors/r9-svc-fingerprint.json"))))
        check("service key fingerprint r9_svc (atem-client vectors)") {
            func alg(_ name: String) -> KeyAlg { name == "p256" ? .p256 : (name == "ed25519" ? .ed25519 : .x25519) }
            for c in a(svcFp["valid"]).map(o) {
                let k = o(c["auth_key"])
                try eq(hex(b64u(s(k["pub"]))), s(c["pub_hex"]), s(c["case"]))
                try eq(try serviceKeyFingerprint(authKey: PublicKeyData(alg: alg(s(k["alg"])), raw: b64u(s(k["pub"])))), s(c["fingerprint"]), s(c["case"]))
            }
            for c in a(svcFp["invalid"]).map(o) {
                let k = o(c["auth_key"])
                try throwsCode(s(c["code"])) { _ = try serviceKeyFingerprint(authKey: PublicKeyData(alg: alg(s(k["alg"])), raw: b64u(s(k["pub"])))) }
            }
            let discord = a(svcFp["valid"]).map(o).first { s($0["case"]).contains("svc-discord") }!
            try eq(try logL().serviceKeyFingerprint(deviceId: "svc-discord"), s(discord["fingerprint"]))
            try eq(try logL().serviceKeyFingerprint(deviceId: "dev-phone"), nil)
        }
        // The host's own vector (src/memory/account_keys.rs H1_VECTOR): h1. of
        // "github.com/agora/atem" under K = [7; 32], kid 0123abcd.
        let h1Vector = "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6"
        check("repo keys and their keyed hashes") {
            try eq(repoKeyOfRemote(url: "git@github.com:Agora-Build/Atem.git"), "github.com/agora-build/atem")
            try eq(repoKeyOfRemote(url: "https://user:tok@github.com/Agora-Build/Atem.git/"), "github.com/agora-build/atem")
            try eq(repoKeyOfRemote(url: "file:///srv/repo.git"), nil)
            try eq(localFolderKey(folderName: "Scratch"), "local:Scratch")
            try eq(hex(repoKeyHashInput(repoKey: "github.com/agora/atem")), hex(utf8("github.com/agora/atem")))
            try eq(try repoKeyHash(key: AccountKey(kid: "0123abcd", k: Data(repeating: 7, count: 32)), repoKey: "github.com/agora/atem"), h1Vector)
            let mac = Data(HMAC<SHA256>.authenticationCode(for: repoKeyHashInput(repoKey: "github.com/agora/atem"),
                                                           using: SymmetricKey(data: Data(repeating: 7, count: 32))))
            try eq(try repoKeyHashFromMac(kid: "0123abcd", mac: mac), h1Vector)
            try throwsCode("malformed") { _ = try repoKeyHashFromMac(kid: "01.23", mac: mac) }
            try throwsCode("malformed") { _ = try repoKeyHashFromMac(kid: "0123abcd", mac: Data(count: 31)) }
            try eq(isRepoKeyHash(text: h1Vector), true)
            try eq(isRepoKeyHash(text: "h1.0123abcd.zz"), false)
        }

        // --------------------- the device list: groups, a host's encryption key
        // The vectors of `others` that follow a `chain` on log L (P*, F*, H*,
        // SV*, U*, EK*; designs/groups.md): a valid one may carry `expect`,
        // the state a verifier derives after it (read here through the log's
        // queries: the live groups, the removed ones, the hosts that may
        // message each other, a host's machine proof and its encryption
        // keys); a held one `hold`, the entry of an action this verifier
        // doesn't know that the list is held at (`evaluate` and `extend` stop
        // there, `unknownAction` says where); a refused one `valid: false`
        // and `reason` (`evaluate` stops with it at index 0; a body the
        // signed-object parse refuses, `array_not_canonical` or `too_large`,
        // never reaches the log: `evaluate` throws). `group_set`,
        // `group_remove` and `host_enc_key` are also rebuilt by their
        // builders, byte for byte, where a builder can write the body, and a
        // manager signs them through the foreign provider under purposes
        // that name them.
        let builtActions: Set<String> = ["group_set", "group_remove", "host_enc_key"]
        // The groups the P* vectors use.
        let groupIds = ["3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3", "8b1d4c7e-2a6f-4e39-b05d-71c8e3f9a4d2", "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15"]
        let chained = a(mlog["others"]).map(o).filter { $0["chain"] != nil }
        func logAfter(_ chain: [String]) throws -> MembershipLog {
            let log = try logL()
            // A carriage holds at most 64 entries.
            for start in stride(from: 0, to: chain.count, by: 32) {
                let part = chain[start..<min(start + 32, chain.count)]
                try eq(try log.extend(entries: part.map(entry), now: now).stop, nil, "chain \(chain)")
            }
            return log
        }
        func hostKeyName(_ hostId: String, _ gen: UInt64) -> String { gen == 1 ? hostId : "\(hostId)-gen-\(gen)" }
        func encKeyOf(_ k: Any?) -> PublicKeyData { PublicKeyData(alg: .x25519, raw: b64u(s(o(k)["pub"]))) }
        // A body's key object with the alg it names (a vector may carry another).
        func keyOf(_ k: Any?) throws -> PublicKeyData {
            let alg: KeyAlg
            switch s(o(k)["alg"]) {
            case "x25519": alg = .x25519
            case "ed25519": alg = .ed25519
            case "p256": alg = .p256
            default: throw Failure(description: "unknown alg \(s(o(k)["alg"]))")
            }
            return PublicKeyData(alg: alg, raw: b64u(s(o(k)["pub"])))
        }
        func algName(_ alg: KeyAlg) -> String {
            switch alg {
            case .p256: return "p256"
            case .ed25519: return "ed25519"
            case .x25519: return "x25519"
            }
        }
        func idsOf(_ groups: [GroupInfo]) -> [String] { groups.map { $0.id } }
        // A group as the vectors' `expect` states it.
        func groupOut(_ p: GroupInfo) -> [String: Any] {
            var out: [String: Any] = ["name": p.name, "address": p.address, "hosts": p.hosts, "messaging": p.messaging]
            if let reposHash = p.reposHash { out["repos_hash"] = reposHash }
            return out
        }
        // What the vectors' `expect` writes down, read through the queries.
        func stateOf(_ log: MembershipLog) throws -> [String: Any] {
            var hosts: [String: Any] = [:]
            var machines: [String: Any] = [:]
            var encKeys: [String: Any] = [:]
            func keyOut(_ k: HostEncKeyInfo) -> [String: Any] {
                ["enc_kid": k.encKid, "pub": b64uString(k.key.raw), "seq": k.seq, "host_trust_gen": k.hostTrustGen]
            }
            for id in ["host-a", "host-b"] {
                let epoch = log.hostMembershipEpoch(hostId: id)
                if let host = log.host(hostId: id) {
                    hosts[id] = host.hostTrustGen
                    if epoch == nil { throw Failure(description: "\(id): a host without a membership epoch") }
                    if let m = host.machine {
                        var machine: [String: Any] = ["kind": m.kind]
                        if let k = m.key { machine["key"] = ["alg": algName(k.alg), "pub": b64uString(k.raw)] as [String: Any] }
                        if let value = m.value { machine["value"] = value }
                        machines[id] = machine
                    }
                } else {
                    try eq(epoch, nil, "\(id) epoch without an add_host")
                }
                if let keysOf = log.hostEncKey(hostId: id) {
                    var item: [String: Any] = ["current": keyOut(keysOf.current)]
                    if let p = keysOf.previous {
                        var previous = keyOut(p.key)
                        previous["retired"] = p.retired
                        previous["replaced_at_seq"] = p.replacedAtSeq
                        item["previous"] = previous
                    }
                    encKeys[id] = item
                }
            }
            var groups: [String: Any] = [:]
            for p in log.groups() { groups[p.id] = groupOut(p) }
            let granted = idsOf(log.messagingGroups(a: "host-a", b: "host-b"))
            let messaging: [Any] = granted.isEmpty ? [] : [["hosts": ["host-a", "host-b"], "groups": granted] as [String: Any]]
            var state: [String: Any] = [
                "hosts": hosts,
                "groups": groups,
                "removed_groups": groupIds.filter { log.groupRemoved(groupId: $0) },
                "messaging": messaging,
                "host_enc_keys": encKeys,
            ]
            if !machines.isEmpty { state["machines"] = machines }
            return state
        }
        check("device list: the queries read every vector's expect, refusals carry their reason, a held list says where it is held") {
            var valid = 0
            var stated = 0
            var refused = 0
            var thrown = 0
            var held = 0
            for v in chained {
                let label = s(v["label"])
                let chain = a(v["chain"]).map(s)
                let log = try logAfter(chain)
                let before = log.head()
                if let hold = v["hold"] as? [String: Any] {
                    held += 1
                    let unknown = UnknownActionInfo(seq: u(hold["seq"]), action: s(hold["action"]))
                    let stop = CarriageStop.unknownAction(index: 0, seq: unknown.seq, action: unknown.action)
                    // A look changes nothing; an extend remembers where it stopped.
                    let looked = try log.evaluate(entries: [entry(label)], now: now)
                    try eq(looked.stop, stop, label)
                    try eq(looked.appended, 0, label)
                    try eq(log.unknownAction(), nil, label)
                    let r = try log.extend(entries: [entry(label)], now: now)
                    try eq(r.stop, stop, label)
                    try eq(r.appended, 0, label)
                    try eq(log.head(), before, "\(label): nothing committed")
                    try eq(log.frozen(), nil, "\(label): nothing frozen")
                    try eq(log.unknownAction(), unknown, label)
                    try eq(log.snapshot().unknownAction(), unknown, label)
                    // The whole chain read at once: the entries before it, and the hold.
                    let read = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + chain.map(entry) + [entry(label)], now: now)
                    try eq(read.head(), before, label)
                    try eq(read.unknownAction(), unknown, label)
                    continue
                }
                if (v["valid"] as? Bool) == false {
                    refused += 1
                    let reason = s(v["reason"])
                    do {
                        let r = try log.evaluate(entries: [entry(label)], now: now)
                        try eq(r.stop, .invalid(index: 0, code: reason), label)
                        try eq(r.appended, 0, label)
                    } catch let e as AtemError {
                        // The parse refuses it before the log sees it:
                        // `evaluate` throws that code, nothing is carried.
                        let (code, detail) = codeOf(e)
                        if code != reason || !["array_not_canonical", "too_large"].contains(reason) {
                            throw Failure(description: "\(label): \(code)/\(detail ?? "")")
                        }
                        thrown += 1
                    }
                    try eq(log.unknownAction(), nil, "\(label): no hold")
                    continue
                }
                valid += 1
                let r = try log.extend(entries: [entry(label)], now: now)
                try eq(r.stop, nil, label)
                try eq(r.appended, 1, label)
                try eq(r.head.hash, s(v["entry_hash"]), label)
                try eq(log.unknownAction(), nil, label)
                guard let expect = v["expect"] as? [String: Any] else { continue }
                stated += 1
                try eq(canon(try stateOf(log)), canon(expect), label)
                let granted = a(expect["messaging"]).first.map { a(o($0)["groups"]).map(s) } ?? []
                for (x, y) in [("host-a", "host-b"), ("host-b", "host-a")] {
                    try eq(idsOf(log.messagingGroups(a: x, b: y)), granted, "\(label) \(x) \(y)")
                    try eq(log.mayMessage(a: x, b: y), !granted.isEmpty, "\(label) \(x) \(y)")
                }
                // A host and itself are not two hosts.
                try eq(log.mayMessage(a: "host-a", b: "host-a"), false, label)
                try eq(log.messagingGroups(a: "host-a", b: "host-a"), [], label)
                for id in ["host-a", "host-b"] {
                    let ofHost = o(expect["groups"]).filter { a(o($0.value)["hosts"]).map(s).contains(id) }.keys.sorted()
                    try eq(idsOf(log.hostGroups(hostId: id)), ofHost, "\(label) \(id)")
                }
                for p in log.groups() {
                    try eq(log.group(groupId: p.id), p, label)
                    try eq(log.groupByAddress(address: p.address.uppercased()), p, "\(label): an address is compared ignoring ASCII case")
                    try eq(log.groupRemoved(groupId: p.id), false, label)
                }
                for id in a(expect["removed_groups"]).map(s) { try eq(log.group(groupId: id), nil, label) }
            }
            try eq(held, 3)
            // The sets out of order of the actions this verifier knows, and
            // the body over the size cap.
            try eq(thrown, 5)
            if !(valid >= 100 && stated >= 29 && refused >= 87) {
                throw Failure(description: "\(valid) valid (\(stated) with expect), \(refused) refused")
            }
        }
        check("device list: a carriage commits up to an unknown action and stops there; the hold ends when the head moves; one that doesn't hold is refused") {
            let log = try logL()
            let r = try log.extend(entries: ["P7_add_host_b", "P8_set", "U9_hold"].map(entry), now: now)
            try eq(r.appended, 2)
            try eq(r.stop, .unknownAction(index: 2, seq: 9, action: "group_archive"))
            try eq(log.head().seq, 8)
            try eq(log.unknownAction(), UnknownActionInfo(seq: 9, action: "group_archive"))
            // The entries before it count: the group is live.
            try eq(log.groups().count, 1)
            // Nothing behind the held entry is read.
            let again = try log.extend(entries: ["U9_hold", "P9_second"].map(entry), now: now)
            try eq(again.appended, 0)
            try eq(log.head().seq, 8)
            // Another entry at that seq this verifier knows moves the head:
            // the hold it remembered names no next entry any more.
            let moved = try log.extend(entries: [entry("P9_second")], now: now)
            try eq(moved.appended, 1)
            try eq(moved.stop, nil)
            try eq(log.unknownAction(), nil)
            // An unknown action that doesn't hold (not one past the head)
            // refuses the chain it is read in, and a carriage whole.
            do {
                _ = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + [entry("U7_wrong_seq")], now: now)
                throw Failure(description: "a chain with an unknown action that doesn't hold verified")
            } catch let e as AtemError {
                guard case let .Membership(_, detail, index) = e else {
                    throw Failure(description: "expected Membership, got \(e)")
                }
                try eq(detail, "malformed")
                try eq(index, 6)
            }
            let fresh = try logL()
            let refused = try fresh.extend(entries: ["P7_add_host_b", "U7_wrong_seq"].map(entry), now: now)
            try eq(refused.appended, 0)
            try eq(refused.stop, .invalid(index: 1, code: "malformed"))
            try eq(fresh.head().seq, 6)
            try eq(fresh.unknownAction(), nil)
        }
        // The group a `group_set` body carries, when every field has the
        // type the builder takes (nil for a body no caller of the builder can
        // express: a field missing or of another type).
        func groupOf(_ group: Any?) -> GroupInfo? {
            guard let p = group as? [String: Any],
                  let id = p["id"] as? String,
                  let name = p["name"] as? String,
                  let address = p["address"] as? String,
                  let hosts = p["hosts"] as? [String],
                  let messaging = p["messaging"] as? Bool else { return nil }
            var reposHash: String? = nil
            if let value = p["repos_hash"] {
                guard let text = value as? String else { return nil }
                reposHash = text
            }
            return GroupInfo(id: id, name: name, address: address, hosts: hosts, messaging: messaging, reposHash: reposHash)
        }
        func buildAction(_ body: [String: Any]) throws -> String {
            let at = u(body["signed_at"])
            switch s(body["action"]) {
            case "group_set":
                return try groupSetAction(group: groupOf(body["group"])!, signedAt: at)
            case "group_remove":
                return try groupRemoveAction(groupId: s(body["group_id"]), signedAt: at)
            case "host_enc_key":
                return try hostEncKeyAction(hostId: s(body["host_id"]), hostTrustGen: u(body["host_trust_gen"]), encKey: keyOf(body["enc_key"]),
                                            encSigB64u: s(body["enc_sig"]), retirePrevious: (body["retire_previous"] as? Bool) == true, signedAt: at)
            default:
                throw Failure(description: "unknown action \(s(body["action"]))")
            }
        }
        // A body no builder writes: another signer's entry (a builder's action is
        // drafted for the signer that asks), or a shape outside the builders'
        // inputs (`retire_previous: false`, a field of another type or missing, a
        // field the action doesn't have, a set out of order).
        func unbuildable(_ v: [String: Any]) -> Bool {
            let body = o(o(v["entry"])["body"])
            let action = body["action"] as? String
            let reason = v["reason"] as? String
            if (body["signer"] as? String) != "dev-mac" || (body["retire_previous"] as? Bool) == false { return true }
            if action == "group_set" && groupOf(body["group"]) == nil { return true }
            if action == "group_remove" && !(body["group_id"] is String) { return true }
            return reason == "unknown_field" || reason == "array_not_canonical"
        }
        let unbuiltWant = [
            "P9_bad_before_signer", "P11_signer_before_removed", "P8_id_missing", "P8_name_number", "P8_hosts_missing", "P8_messaging_missing",
            "P8_messaging_string", "P8_group_string", "P8_hosts_unsorted", "P8_hosts_duplicate", "P8_unknown_field", "P9_remove_with_group",
            "P9_set_by_service", "P9_set_by_recovery", "P9_set_by_phone", "EK8_retire_false",
        ]
        check("device list: the builders reproduce the vectors; check_change advises on a new group beside 64 live ones and a reused key; change_advisories on an early second rotation") {
            var built = 0
            var refusedByBuilder = 0
            var full = 0
            var advised = 0
            var unbuilt: [String] = []
            for v in chained.filter({ builtActions.contains(s(o(o($0["entry"])["body"])["action"])) }) {
                let label = s(v["label"])
                let body = o(o(v["entry"])["body"])
                if unbuildable(v) {
                    unbuilt.append(label)
                    continue
                }
                // A shape the verifier refuses by itself is the builder's refusal too.
                let reason = v["reason"] as? String
                if let reason = reason, ["bad_group", "malformed", "wrong_alg"].contains(reason) {
                    try throwsCode(reason) { _ = try buildAction(body) }
                    refusedByBuilder += 1
                    continue
                }
                let log = try logAfter(a(v["chain"]).map(s))
                let action = try buildAction(body)
                built += 1
                let signedAt = u(body["signed_at"])
                try eq(try log.draftEntry(signer: "dev-mac", signedAt: signedAt, actionJson: action), s(v["jcs"]), label)
                // A group that isn't live, beside 64 live ones.
                var newAtTheLimit = false
                if s(body["action"]) == "group_set", log.groups().count == 64 {
                    newAtTheLimit = log.group(groupId: s(o(body["group"])["id"])) == nil
                }
                if newAtTheLimit { full += 1 }
                var want: ChangeRefusalInfo? = nil
                if newAtTheLimit {
                    want = .groupsFull
                } else if reason == "enc_key_reused" {
                    want = .encKeyReused
                }
                try eq(try log.checkChange(actionJson: action, nowMs: signedAt), want, "\(label) check_change")
                if reason == "too_many_groups" { try eq(want, .groupsFull, label) }
                // change_advisories: check_change's refusal, else
                // previous_key_window for a host_enc_key of a host whose
                // previous key isn't retired and was replaced by an entry
                // signed less than 24 h before.
                var window: [ChangeAdvisoryInfo] = []
                if s(body["action"]) == "host_enc_key", want == nil, let hostId = body["host_id"] as? String,
                   let p = log.hostEncKey(hostId: hostId)?.previous, !p.retired {
                    let labels = a(mlog["log"]).map { s(o($0)["label"]) } + a(v["chain"]).map(s)
                    let replacedAt = u(labels.map { o(o(byLabel[$0]!["entry"])["body"]) }.first { u($0["seq"]) == p.replacedAtSeq }!["signed_at"])
                    if signedAt < replacedAt + 86_400_000 {
                        window = [.previousKeyWindow(hostId: hostId, previousEncKid: p.key.encKid, replacedAtSeq: p.replacedAtSeq, replacedSignedAt: replacedAt)]
                    }
                }
                try eq(try log.changeAdvisories(actionJson: action, nowMs: signedAt), ChangeReviewInfo(refusal: want, advisories: window), "\(label) change_advisories")
                advised += window.count
            }
            // A new group beside 64: the one the verifier refuses for it,
            // and the one it refuses for its address first; one that follows
            // a removal is let through.
            try eq(full, 2)
            // Every vector of the three actions reproduces through its
            // builder, but those no builder writes and the shapes the builder
            // itself refuses.
            try eq(unbuilt, unbuiltWant)
            if !(built >= 100 && refusedByBuilder >= 20) {
                throw Failure(description: "\(built) built, \(refusedByBuilder) refused by the builder")
            }
            if advised < 1 { throw Failure(description: "\(advised) advised") }
        }
        check("device list: shapes the verifier refuses by itself") {
            func good() -> GroupInfo {
                GroupInfo(id: groupIds[0], name: "Atem", address: "atem", hosts: ["host-b", "host-a", "host-b"], messaging: true, reposHash: nil)
            }
            // A group's hosts are a set, in any order.
            try eq(try groupSetAction(group: good(), signedAt: 1),
                   "{\"action\":\"group_set\",\"group\":{\"address\":\"atem\",\"hosts\":[\"host-a\",\"host-b\"],\"id\":\"\(groupIds[0])\",\"messaging\":true,\"name\":\"Atem\"}}")
            let edits: [(inout GroupInfo) -> Void] = [
                { $0.id = $0.id.uppercased() },
                { $0.id = "atem" },
                { $0.name = "" },
                { $0.name = "a\nb" },
                { $0.address = "astation" },
                { $0.address = "AStation" },
                { $0.address = "a_b" },
                { $0.hosts = ["Not an id"] },
                { $0.reposHash = String(repeating: "AB", count: 32) },
                { $0.reposHash = String(repeating: "ab", count: 31) },
            ]
            for (i, edit) in edits.enumerated() {
                var group = good()
                edit(&group)
                do {
                    _ = try groupSetAction(group: group, signedAt: 1)
                    throw Failure(description: "edit \(i) built")
                } catch let e as AtemError {
                    guard case let .Membership(code, detail, _) = e else {
                        throw Failure(description: "edit \(i): expected Membership, got \(e)")
                    }
                    try eq(code, "membership_invalid", "edit \(i)")
                    try eq(detail, "bad_group", "edit \(i)")
                }
            }
            try throwsCode("bad_group") { _ = try groupRemoveAction(groupId: "atem", signedAt: 1) }
            try throwsCode("bad_group") { _ = try groupRemoveAction(groupId: groupIds[0].uppercased(), signedAt: 1) }
            try eq(try groupRemoveAction(groupId: groupIds[0], signedAt: 1), "{\"action\":\"group_remove\",\"group_id\":\"\(groupIds[0])\"}")
            let ek = o(o(byLabel["EK7_set"]!["entry"])["body"])
            let hostA = PublicKeyData(alg: .ed25519, raw: unhex(s(key("host-a", "host_key")["pub_hex"])))
            try throwsCode("wrong_alg") { _ = try hostEncKeyAction(hostId: "host-a", hostTrustGen: 1, encKey: hostA, encSigB64u: s(ek["enc_sig"]), retirePrevious: false, signedAt: 1) }
            try throwsCode("malformed") { _ = try hostEncKeyAction(hostId: "host-a", hostTrustGen: 1, encKey: encKeyOf(ek["enc_key"]), encSigB64u: "AAAA", retirePrevious: false, signedAt: 1) }
            try throwsCode("malformed") { _ = try hostEncKeyAction(hostId: "host-a", hostTrustGen: 1, encKey: encKeyOf(ek["enc_key"]), encSigB64u: s(ek["enc_sig"]) + "=", retirePrevious: false, signedAt: 1) }
        }
        // The address an app gives a group (designs/groups.md §2; the
        // vectors' `addresses`): through the export, and the log's own form,
        // which passes its live groups' addresses.
        check("device list: an address is made from a name") {
            let cases = a(mlog["addresses"]).map(o)
            if cases.count < 18 { throw Failure(description: "\(cases.count) cases") }
            for c in cases {
                try eq(groupAddressFromName(name: s(c["name"]), taken: a(c["taken"]).map(s)), s(c["address"]), s(c["name"]))
            }
            // P8_set's group has the address `atem`.
            let log = try logAfter(["P7_add_host_b", "P8_set"])
            try eq(log.groupAddress(name: "Atem"), "Atem-2")
            try eq(log.groupAddress(name: "Truck and Genie"), "Truck-and-Genie")
            try eq(log.groupAddress(name: "Atem"), groupAddressFromName(name: "Atem", taken: ["atem"]))
        }
        // A service scope's `groups` are group ids (the SV7* vectors):
        // the builder writes their bodies and refuses what the verifier
        // refuses, and the log reads the grant back.
        check("device list: a service scope lists group ids") {
            var built = 0
            var refused = 0
            for v in chained.filter({ s($0["label"]).hasPrefix("SV7_") }) {
                let label = s(v["label"])
                let reason = v["reason"] as? String
                // A set out of order: the builder sorts what it is given.
                if reason == "array_not_canonical" { continue }
                let body = o(o(v["entry"])["body"])
                let scope = o(body["scope"])
                let info = ServiceScopeInfo(hosts: a(scope["hosts"]).map(s), groups: scope["groups"].map { a($0).map(s) },
                                            sessions: scope["sessions"].map { a($0).map(s) }, ops: a(scope["ops"]).map(s))
                let signedAt = u(body["signed_at"])
                func action() throws -> String {
                    try serviceSetRolesAction(deviceId: s(body["device_id"]), scope: info, expiresAt: u(body["expires_at"]), signedAt: signedAt)
                }
                if let reason = reason {
                    refused += 1
                    try throwsCode(reason) { _ = try action() }
                    continue
                }
                built += 1
                let log = try logL()
                try eq(try log.draftEntry(signer: "dev-mac", signedAt: signedAt, actionJson: action()), s(v["jcs"]), label)
                try eq(try log.extend(entries: [entry(label)], now: now).stop, nil, label)
                try eq(log.serviceGrant(deviceId: "svc-discord")!.scope, info, label)
            }
            try eq(built, 3)
            try eq(refused, 5)
        }
        // What a host replays from an entry: its effects.
        check("device list: the effects name a group set or removed and a host's key") {
            func effects(_ label: String) throws -> [MembershipEffect] {
                let r = try logAfter(a(byLabel[label]!["chain"]).map(s)).evaluate(entries: [entry(label)], now: now)
                try eq(r.stop, nil, label)
                return r.effects
            }
            try eq(try effects("P8_set").contains(MembershipEffect.groupSet(groupId: groupIds[0])), true, "P8_set")
            try eq(try effects("P10_remove").contains(MembershipEffect.groupRemoved(groupId: groupIds[0])), true, "P10_remove")
            try eq(try effects("EK9_rotate_retire").contains(MembershipEffect.hostEncKeySet(hostId: "host-a", retirePrevious: true)), true, "EK9_rotate_retire")
        }
        check("device list: verifyHostEncSig binds every field of a host's enc_sig") {
            let ek = o(o(byLabel["EK7_set"]!["entry"])["body"])
            let sig = s(ek["enc_sig"])
            func hostKey(_ name: String) -> PublicKeyData { PublicKeyData(alg: .ed25519, raw: unhex(s(key(name, "host_key")["pub_hex"]))) }
            let enc = encKeyOf(ek["enc_key"])
            func verify(_ host: PublicKeyData, _ acct: String, _ genesisHex: String, _ hostId: String, _ gen: UInt64, _ encKey: PublicKeyData, _ signature: String) -> Bool {
                verifyHostEncSig(hostKey: host, accountId: acct, genesisHash: genesisHex, hostId: hostId, hostTrustGen: gen, encKey: encKey, encSigB64u: signature)
            }
            try eq(verify(hostKey("host-a"), account, genesis, "host-a", 1, enc, sig), true)
            try eq(verify(hostKey("host-b"), account, genesis, "host-a", 1, enc, sig), false, "another host's key")
            try eq(verify(hostKey("host-a"), "acct-other", genesis, "host-a", 1, enc, sig), false, "account")
            try eq(verify(hostKey("host-a"), account, String(repeating: "00", count: 32), "host-a", 1, enc, sig), false, "genesis")
            try eq(verify(hostKey("host-a"), account, genesis, "host-b", 1, enc, sig), false, "host id")
            try eq(verify(hostKey("host-a"), account, genesis, "host-a", 2, enc, sig), false, "generation")
            try eq(verify(hostKey("host-a"), account, genesis, "host-a", 1, encKeyOf(o(o(byLabel["EK8_rotate"]!["entry"])["body"])["enc_key"]), sig), false, "key")
            let p256 = PublicKeyData(alg: .p256, raw: unhex(s(key("dev-mac", "auth")["pub_hex"])))
            try eq(verify(p256, account, genesis, "host-a", 1, enc, sig), false, "a P-256 host key")
            try eq(verify(hostKey("host-a"), account, genesis, "host-a", 1, PublicKeyData(alg: .ed25519, raw: enc.raw), sig), false, "an Ed25519 enc_key")
            try eq(verify(hostKey("host-a"), account, "not hex", "host-a", 1, enc, sig), false, "a malformed genesis")
            try eq(verify(hostKey("host-a"), account, genesis, "host-a", 1, enc, "AAAA"), false, "a short signature")
            // Every enc_sig of the vectors whose binding fields parse (they carry
            // enc_sig_input_hex) verifies under the host key of its generation, but the bad one.
            for v in chained.filter({ $0["enc_sig_input_hex"] != nil }) {
                let b = o(o(v["entry"])["body"])
                let gen = u(b["host_trust_gen"])
                try eq(verify(hostKey(hostKeyName(s(b["host_id"]), gen)), account, genesis, s(b["host_id"]), gen, encKeyOf(b["enc_key"]), s(b["enc_sig"])),
                       (v["reason"] as? String) != "bad_enc_sig", s(v["label"]))
            }
        }
        // The verifier's own inventory: r9-vectors-delegated-wire's
        // `verifier`, what this binding's verifier reports about itself
        // (session-v1 R9.2 "How a verifier reports itself"; Atem's proposal,
        // for Astation's agreement): version 3, the fourteen
        // actions, sorted by bytes, each once; every action the
        // membership-log vectors sign is one of them, but the unknown action
        // of the U* vectors.
        let wireShapes = try load("r9-vectors-delegated-wire")
        check("verifier inventory: version and known actions (R9.2)") {
            let ours = verifierInventory()
            let pinned = o(wireShapes["verifier"])
            try eq(UInt64(ours.version), u(pinned["version"]), "version")
            try eq(ours.actions, a(pinned["actions"]).map(s), "actions")
            try eq(ours.version, 3)
            try eq(ours.actions.count, 14)
            for (x, y) in zip(ours.actions, ours.actions.dropFirst()) where !Array(x.utf8).lexicographicallyPrecedes(Array(y.utf8)) {
                throw Failure(description: "not sorted at \(y)")
            }
            let unknown: Set<String> = ["group_archive", "Group-Archive"]
            for v in vectors {
                let action = s(o(o(v["entry"])["body"])["action"])
                if ours.actions.contains(action) == unknown.contains(action) { throw Failure(description: "\(s(v["label"])): \(action)") }
            }
            for x in builtActions where !ours.actions.contains(x) {
                throw Failure(description: "\(x) isn't listed")
            }
        }
        // The device check's requirement of each unsigned body (session-v1
        // R9.2 "The device check's helper"; designs/groups.md §9):
        // r9-vectors-required-verifier's requirement, or its refusal as
        // Membership(membership_invalid, the case's reason).
        let requirementFile = try load("r9-vectors-required-verifier")
        let requirements = a(requirementFile["cases"]).map(o)
        check("required verifier: the cases") { try eq(requirements.count, 58) }
        for value in requirements {
            check("required verifier: " + s(value["label"])) {
                let body = s(value["body_json"])
                if value["reject"] as? Bool == true {
                    do {
                        _ = try membershipRequiredVersion(bodyJson: body)
                        throw Failure(description: "invalid body accepted")
                    } catch let e as AtemError {
                        guard case let .Membership(code, detail, index) = e else {
                            throw Failure(description: "expected Membership, got \(e)")
                        }
                        try eq(code, "membership_invalid", "code")
                        try eq(detail, s(value["reason"]), "reason")
                        try eq(index == nil, true, "index")
                    }
                } else {
                    let actual = try membershipRequiredVersion(bodyJson: body)
                    if let expected = value["requirement"] as? [String: Any] {
                        try eq(actual, VerifierRequirement(action: s(expected["action"]),
                            minimumVersion: UInt32(u(expected["minimum_version"]))))
                    } else { try eq(actual, nil as VerifierRequirement?) }
                }
            }
        }
        // A member's verifier report (session-v1 R9.2 "How a verifier
        // reports itself"; agreed for implementation on Astation #101): each
        // challenge read or refused; each report verified, or refused as
        // Report(code); each builder case as a VerifierReportRequest (its
        // body but the process, which is this core's); the immutable
        // request's finishes, signed here with CryptoKit (another body,
        // another member: refused); and the synchronous signer through the
        // app's provider.
        let vrep = try load("r9-vectors-verifier-report")
        func vrepLog(_ c: [String: Any]) throws -> MembershipLog {
            let at = HostClock(wallMs: u(c["now_ms"]), monoMs: 1000, bootId: "boot-1")
            let entries = a(vrep["entries"]).map(o)
            let chain = a(c["chain"]).map { label in js(entries.first { s($0["label"]) == s(label) }!["entry"]!) }
            let log = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + chain, now: at)
            if let freeze = c["freeze"] { _ = try log.extend(entries: [entry(s(freeze))], now: at) }
            return log
        }
        func reportError(_ code: String, _ f: () throws -> Void) throws {
            do {
                try f()
            } catch let e as AtemError {
                guard case let .Report(got, _) = e else { throw Failure(description: "expected Report(\(code)), got \(e)") }
                try eq(got, code, "code")
                return
            }
            throw Failure(description: "expected Report(\(code)), nothing thrown")
        }
        func vrepOut(_ v: VerifiedReport) -> [String: Any] {
            [
                "signer": v.signer, "kind": v.kind == .native ? "native" : "service", "slot": v.slot,
                "process": v.process, "connection": v.connection,
                "head": ["seq": v.head.seq, "hash": v.head.hash] as [String: Any],
                "at_head": v.atHead,
                "inventory": ["version": v.inventory.version, "actions": v.inventory.actions] as [String: Any],
                "expires_at": v.expiresAt,
            ]
        }
        func vrepRequest(_ log: MembershipLog, _ c: [String: Any], _ challenge: [String: Any], _ slot: String, _ key: String) throws -> VerifierReportRequest {
            try VerifierReportRequest(log: log, challengeJson: js(challenge), signer: s(c["signer"]), slot: slot,
                origin: s(c["station"]), keyId: key, nowMs: u(c["now_ms"]))
        }
        check("verifier report: challenges") {
            for c in a(vrep["challenges"]).map(o) {
                guard let fields = c["fields"] as? [String: Any] else {
                    try reportError(s(c["code"])) { _ = try parseVerifierReportChallenge(challengeJson: s(c["text"])) }
                    continue
                }
                let r = try parseVerifierReportChallenge(challengeJson: s(c["text"]))
                let got: [String: Any] = ["signer": r.signer, "slot": r.slot, "origin": r.origin, "connection": r.connection,
                    "nonce": r.nonce, "issued_at": r.issuedAt, "expires_at": r.expiresAt]
                try eq(canon(got), canon(fields), s(c["label"]))
            }
            func fresh(_ origin: String) throws -> VerifierReportChallenge {
                try parseVerifierReportChallenge(challengeJson: try verifierReportChallenge(signer: "member:dev-phone",
                    slot: "astation-ios", origin: origin, connection: 3, issuedAt: 1_793_264_000_000, expiresAt: 1_793_264_030_000))
            }
            let one = try fresh("https://Station-Dev.agora.build/")
            let two = try fresh("https://station-dev.agora.build")
            try eq(one.origin, "https://station-dev.agora.build", "the Station normalized")
            try eq(one.nonce == two.nonce, false, "a fresh nonce each time")
            try reportError("malformed") {
                _ = try verifierReportChallenge(signer: "member:dev-phone", slot: "astation-ios", origin: "https://station-dev.agora.build",
                    connection: 3, issuedAt: 1_793_264_000_000, expiresAt: 1_793_264_030_001)
            }
        }
        check("verifier report: reports") {
            for c in a(vrep["valid"]).map(o) + a(vrep["invalid"]).map(o) {
                let verify = { try verifyVerifierReport(log: try vrepLog(c), reportJson: s(c["report"]),
                    expectedChallengeJson: js(o(c["challenge"])), nowMs: u(c["now_ms"])) }
                if let expect = c["expect"] as? [String: Any] {
                    try eq(canon(vrepOut(try verify())), canon(expect), s(c["label"]))
                } else {
                    try reportError(s(c["code"])) { _ = try verify() }
                }
            }
            // Among them: a native whose roles changed, a recovery still
            // waiting, and a high-S P-256 signature.
            var byCase: [String: [String: Any]] = [:]
            for c in a(vrep["valid"]).map(o) + a(vrep["invalid"]).map(o) { byCase[s(c["label"])] = c }
            try eq(o(byCase["native_after_set_roles"]!["expect"])["at_head"] as? Bool, false, "native_after_set_roles")
            try eq(s(byCase["pending_recovery_subject"]!["code"]), "unknown_signer", "pending_recovery_subject")
            try eq(s(byCase["high_s_signature"]!["code"]), "bad_signature", "high_s_signature")
        }
        check("verifier report: the builder") {
            for c in a(vrep["builder"]).map(o) + a(vrep["request"]).map(o) {
                let build = { try vrepRequest(try vrepLog(c), c, o(c["challenge"]), s(c["slot"]), "key") }
                guard let want = c["body_but_process"] as? [String: Any] else {
                    try reportError(s(c["code"])) { _ = try build() }
                    continue
                }
                let text = try build().bodyJson()
                var body = o(try JSONSerialization.jsonObject(with: Data(text.utf8)))
                try eq(body.removeValue(forKey: "process") as? String, verifierReportProcess(), "\(s(c["label"])): this core's process")
                try eq(canon(body), canon(want), s(c["label"]))
            }
        }
        check("verifier report: the immutable request") {
            #if canImport(CryptoKit)
            let reporters = CryptoKitKeys()
            for name in ["dev-phone", "dev-mac", "dev-desk", "svc-discord"] {
                let k = key(name, "auth")
                if s(k["alg"]) == "p256" { try reporters.addP256("\(name)/auth", secret: unhex(s(k["secret_hex"]))) }
                else { try reporters.addEd25519("\(name)/auth", seed: unhex(s(k["secret_hex"]))) }
            }
            for c in a(vrep["request"]).map(o) {
                let log = try vrepLog(c)
                let keyId = s(c["key"])
                let held = try vrepRequest(log, c, o(c["challenge"]), s(c["slot"]), keyId)
                let body = held.bodyJson()
                let sr = held.signRequest()
                try eq(sr.purpose, .verifierReport, "purpose")
                try eq(sr.freshConfirmation, false, "no confirmation")
                try eq(sr.label, s(o(c["sign_request"])["label"]), "label")
                try eq(sr.keyId, keyId, "key")
                try eq(sr.bodyJson, body, "the held body shown")
                try eq(hex(sr.input), hex(encodeFields(fields: [utf8(sr.label), utf8(body)])), "input")
                for f in a(c["finishes"]).map(o) {
                    var input = sr.input
                    if let over = f["over"] as? [String: Any] {
                        var other = o(c["challenge"])
                        other["slot"] = s(over["slot"])
                        input = try vrepRequest(log, c, other, s(over["slot"]), keyId).signRequest().input
                    }
                    let signer = s(f["signed_with"])
                    let raw = try reporters.sign(request: SignRequest(keyId: signer, purpose: .verifierReport,
                        freshConfirmation: false, label: sr.label, input: input, bodyJson: nil))
                    let sig = try reporters.publicKey(keyId: signer).alg == .p256 ? lowS(raw) : raw
                    if let code = f["code"] {
                        try reportError(s(code)) { _ = try held.finish(signature: sig) }
                    } else {
                        try eq(try held.finish(signature: sig), "{\"body\":\(body),\"sig\":\"\(b64uString(sig))\"}", "\(s(c["label"])) \(s(f["label"]))")
                    }
                }
                try eq(held.bodyJson(), body, "the held body never changes")
            }
            #endif
        }
        check("verifier report: the synchronous signer, through the app's provider") {
            #if canImport(CryptoKit)
            let c = o(a(vrep["request"])[0])
            let log = try vrepLog(c)
            let phone = CryptoKitKeys()
            try phone.addP256("dev-phone/auth", secret: unhex(s(key("dev-phone", "auth")["secret_hex"])))
            try phone.addP256("dev-mac/auth", secret: unhex(s(key("dev-mac", "auth")["secret_hex"])))
            func sign(_ keyId: String) throws -> String {
                try signVerifierReport(provider: phone, log: log, challengeJson: js(o(c["challenge"])), signer: s(c["signer"]),
                    slot: s(c["slot"]), origin: s(c["station"]), keyId: keyId, nowMs: u(c["now_ms"]))
            }
            let v = try verifyVerifierReport(log: log, reportJson: try sign("dev-phone/auth"),
                expectedChallengeJson: js(o(c["challenge"])), nowMs: u(c["now_ms"]))
            try eq(v.process, verifierReportProcess(), "process")
            try eq(phone.requests.count, 1, "one request")
            try eq(phone.requests[0].purpose, .verifierReport, "purpose")
            try eq(phone.requests[0].freshConfirmation, false, "no confirmation")
            try reportError("bad_signature") { _ = try sign("dev-mac/auth") }
            #endif
        }
        // A manager's signer report (host-work-v1 §11.1 "The signer
        // report"; Astation #114 item 4): each challenge read or refused;
        // each report verified with its exported records and roster (v2), or
        // refused as Report(code); each builder case as a SignerReportRequest
        // (its body but the process and the roster's hash, which are this
        // core's: the hash recomputed here over the case's roster and this
        // core's process); the immutable request's finishes, signed here with
        // CryptoKit (another body, another member: refused); and the
        // synchronous signer through the app's provider.
        let srep = try load("r9-vectors-signer-report")
        func srepLog(_ c: [String: Any]) throws -> MembershipLog {
            let at = HostClock(wallMs: u(c["now_ms"]), monoMs: 1000, bootId: "boot-1")
            let entries = a(srep["entries"]).map(o)
            let chain = a(c["chain"]).map { label in js(entries.first { s($0["label"]) == s(label) }!["entry"]!) }
            let log = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + chain, now: at)
            if let freeze = c["freeze"] { _ = try log.extend(entries: [entry(s(freeze))], now: at) }
            return log
        }
        func recoveryOut(_ r: SignerReportRecovery) -> [String: Any] {
            ["generation": r.generation, "plan_id": r.planId, "candidate_feed_id": r.candidateFeedId,
             "source_hash": r.sourceHash, "evidence_hash": r.evidenceHash]
        }
        func recoveryIn(_ r: [String: Any]) -> SignerReportRecovery {
            SignerReportRecovery(generation: s(r["generation"]), planId: s(r["plan_id"]), candidateFeedId: s(r["candidate_feed_id"]),
                sourceHash: s(r["source_hash"]), evidenceHash: s(r["evidence_hash"]))
        }
        // A builder case's journal: its roster the file's ids, then this
        // core's own process when the case's own_process says so.
        func journalIn(_ c: [String: Any]) -> SignerJournalView {
            let j = o(c["journal"])
            let own = (c["own_process"] as? Bool) == true ? [verifierReportProcess()] : []
            return SignerJournalView(id: s(j["id"]), since: u(j["since"]), revision: u(j["revision"]),
                records: a(j["records"]).map(s), drafts: a(j["drafts"]).map(s), processes: a(j["processes"]).map(s) + own)
        }
        // SHA-256(enc(["atem-signer-report-processes-v1", p1…pn])) over the
        // raw ids sorted by bytes.
        func processesHash(_ ids: [String]) -> String {
            let raw = ids.map(b64u).sorted { $0.lexicographicallyPrecedes($1) }
            return hex(Data(SHA256.hash(data: encodeFields(fields: [utf8("atem-signer-report-processes-v1")] + raw))))
        }
        func srepOut(_ v: VerifiedSignerReport) -> [String: Any] {
            [
                "signer": v.signer, "slot": v.slot, "process": v.process, "connection": v.connection,
                "head": ["seq": v.head.seq, "hash": v.head.hash] as [String: Any],
                "at_head": v.atHead,
                "recovery": recoveryOut(v.recovery),
                "journal": ["id": v.journal.id, "since": v.journal.since, "revision": v.journal.revision,
                            "records": v.journal.records, "records_hash": v.journal.recordsHash,
                            "drafts": v.journal.drafts, "drafts_hash": v.journal.draftsHash,
                            "processes": v.journal.processes, "processes_hash": v.journal.processesHash] as [String: Any],
                "records": v.records,
                "processes": v.processes,
            ]
        }
        func srepRequest(_ log: MembershipLog, _ c: [String: Any], _ challenge: [String: Any], _ slot: String, _ key: String) throws -> SignerReportRequest {
            try SignerReportRequest(log: log, challengeJson: js(challenge), signer: s(c["signer"]), slot: slot,
                origin: s(c["station"]), journal: journalIn(c), keyId: key, nowMs: u(c["now_ms"]))
        }
        check("signer report: challenges") {
            for c in a(srep["challenges"]).map(o) {
                guard let fields = c["fields"] as? [String: Any] else {
                    try reportError(s(c["code"])) { _ = try parseSignerReportChallenge(challengeJson: s(c["text"])) }
                    continue
                }
                let r = try parseSignerReportChallenge(challengeJson: s(c["text"]))
                let got: [String: Any] = ["signer": r.signer, "slot": r.slot, "origin": r.origin, "connection": r.connection,
                    "nonce": r.nonce, "issued_at": r.issuedAt, "expires_at": r.expiresAt, "recovery": recoveryOut(r.recovery)]
                try eq(canon(got), canon(fields), s(c["label"]))
            }
            let recovery = recoveryIn(o(o(o(a(srep["challenges"])[0])["fields"])["recovery"]))
            func fresh(_ origin: String) throws -> SignerReportChallenge {
                try parseSignerReportChallenge(challengeJson: try signerReportChallenge(signer: "member:dev-phone",
                    slot: "astation-ios", origin: origin, connection: 3, issuedAt: 1_793_264_000_000, expiresAt: 1_793_264_030_000,
                    recovery: recovery))
            }
            let one = try fresh("https://Station-Dev.agora.build/")
            let two = try fresh("https://station-dev.agora.build")
            try eq(one.origin, "https://station-dev.agora.build", "the Station normalized")
            try eq(one.recovery == recovery, true, "the recovery echoed")
            try eq(one.nonce == two.nonce, false, "a fresh nonce each time")
            var leadingZero = recovery
            leadingZero.generation = "07"
            try reportError("malformed") {
                _ = try signerReportChallenge(signer: "member:dev-phone", slot: "astation-ios", origin: "https://station-dev.agora.build",
                    connection: 3, issuedAt: 1_793_264_000_000, expiresAt: 1_793_264_030_000, recovery: leadingZero)
            }
            try reportError("malformed") {
                _ = try signerReportChallenge(signer: "service:svc-discord", slot: "astation-ios", origin: "https://station-dev.agora.build",
                    connection: 3, issuedAt: 1_793_264_000_000, expiresAt: 1_793_264_030_000, recovery: recovery)
            }
        }
        check("signer report: reports") {
            for c in a(srep["valid"]).map(o) + a(srep["invalid"]).map(o) {
                let verify = { try verifySignerReport(log: try srepLog(c), reportJson: s(c["report"]),
                    expectedChallengeJson: js(o(c["challenge"])), exportedRecordsJson: a(c["exported"]).map(s),
                    exportedProcesses: a(c["exported_processes"]).map(s), nowMs: u(c["now_ms"])) }
                if let expect = c["expect"] as? [String: Any] {
                    try eq(canon(srepOut(try verify())), canon(expect), s(c["label"]))
                } else {
                    try reportError(s(c["code"])) { _ = try verify() }
                }
            }
            // Among them: a body in signing with no saved signature, a
            // native that never held manage, and a high-S P-256 signature.
            var byCase: [String: [String: Any]] = [:]
            for c in a(srep["valid"]).map(o) + a(srep["invalid"]).map(o) { byCase[s(c["label"])] = c }
            try eq(s(byCase["records_possibly_signed"]!["code"]), "records_mismatch", "records_possibly_signed")
            try eq(s(byCase["not_a_manager"]!["code"]), "not_a_manager", "not_a_manager")
            try eq(s(byCase["high_s_signature"]!["code"]), "bad_signature", "high_s_signature")
            try eq(s(byCase["processes_own_absent"]!["code"]), "processes_mismatch", "processes_own_absent")
            try eq(s(byCase["v1_report"]!["code"]), "malformed", "v1_report")
        }
        check("signer report: the builder") {
            for c in a(srep["builder"]).map(o) + a(srep["request"]).map(o) {
                let build = { try srepRequest(try srepLog(c), c, o(c["challenge"]), s(c["slot"]), "key") }
                guard let want = c["body_but_process"] as? [String: Any] else {
                    try reportError(s(c["code"])) { _ = try build() }
                    continue
                }
                let text = try build().bodyJson()
                var body = o(try JSONSerialization.jsonObject(with: Data(text.utf8)))
                try eq(body.removeValue(forKey: "process") as? String, verifierReportProcess(), "\(s(c["label"])): this core's process")
                var journal = o(body["journal"])
                try eq(journal.removeValue(forKey: "processes_hash") as? String, processesHash(journalIn(c).processes),
                    "\(s(c["label"])): the roster's hash")
                body["journal"] = journal
                try eq(canon(body), canon(want), s(c["label"]))
            }
        }
        check("signer report: the plan predicate") {
            // signerReportPlanRecord: .inPlan or .notInPlan(reason:), or
            // Report(code); every reason among them.
            var reasons = Set<String>()
            for c in a(srep["plan_predicate"]).map(o) {
                let judge = { try signerReportPlanRecord(log: try srepLog(c), bodyJson: s(c["body"]),
                    member: s(c["member"]), origin: s(c["origin"])) }
                if let code = c["code"] {
                    try reportError(s(code)) { _ = try judge() }
                    continue
                }
                let inPlan = (c["in_plan"] as? Bool) == true
                let want: SignerPlanRecord = inPlan ? .inPlan : .notInPlan(reason: s(c["reason"]))
                try eq(try judge() == want, true, s(c["label"]))
                if !inPlan { reasons.insert(s(c["reason"])) }
            }
            try eq(reasons.sorted(), ["another_account", "another_genesis", "another_origin", "another_signer"], "every reason")
        }
        check("signer report: the immutable request") {
            #if canImport(CryptoKit)
            let reporters = CryptoKitKeys()
            for name in ["dev-phone", "dev-mac", "dev-desk"] {
                let k = key(name, "auth")
                if s(k["alg"]) == "p256" { try reporters.addP256("\(name)/auth", secret: unhex(s(k["secret_hex"]))) }
                else { try reporters.addEd25519("\(name)/auth", seed: unhex(s(k["secret_hex"]))) }
            }
            for c in a(srep["request"]).map(o) {
                let log = try srepLog(c)
                let keyId = s(c["key"])
                let held = try srepRequest(log, c, o(c["challenge"]), s(c["slot"]), keyId)
                let body = held.bodyJson()
                let sr = held.signRequest()
                try eq(sr.purpose, .signerReport, "purpose")
                try eq(sr.freshConfirmation, true, "a fresh confirmation")
                try eq(sr.label, s(o(c["sign_request"])["label"]), "label")
                try eq(sr.keyId, keyId, "key")
                try eq(sr.bodyJson, body, "the held body shown")
                try eq(hex(sr.input), hex(encodeFields(fields: [utf8(sr.label), utf8(body)])), "input")
                for f in a(c["finishes"]).map(o) {
                    var input = sr.input
                    if let over = f["over"] as? [String: Any] {
                        var other = o(c["challenge"])
                        other["slot"] = s(over["slot"])
                        input = try srepRequest(log, c, other, s(over["slot"]), keyId).signRequest().input
                    }
                    let signer = s(f["signed_with"])
                    let raw = try reporters.sign(request: SignRequest(keyId: signer, purpose: .signerReport,
                        freshConfirmation: true, label: sr.label, input: input, bodyJson: nil))
                    let sig = try reporters.publicKey(keyId: signer).alg == .p256 ? lowS(raw) : raw
                    if let code = f["code"] {
                        try reportError(s(code)) { _ = try held.finish(signature: sig) }
                    } else {
                        try eq(try held.finish(signature: sig), "{\"body\":\(body),\"sig\":\"\(b64uString(sig))\"}", "\(s(c["label"])) \(s(f["label"]))")
                    }
                }
                try eq(held.bodyJson(), body, "the held body never changes")
            }
            #endif
        }
        check("signer report: the synchronous signer, through the app's provider") {
            #if canImport(CryptoKit)
            let c = o(a(srep["request"])[0])
            let log = try srepLog(c)
            let phone = CryptoKitKeys()
            try phone.addP256("dev-phone/auth", secret: unhex(s(key("dev-phone", "auth")["secret_hex"])))
            try phone.addP256("dev-mac/auth", secret: unhex(s(key("dev-mac", "auth")["secret_hex"])))
            func sign(_ keyId: String) throws -> String {
                try signSignerReport(provider: phone, log: log, challengeJson: js(o(c["challenge"])), signer: s(c["signer"]),
                    slot: s(c["slot"]), origin: s(c["station"]), journal: journalIn(c), keyId: keyId, nowMs: u(c["now_ms"]))
            }
            let records = try ["phone_revoke", "phone_interrupt", "phone_plain_revoke"].map { label in
                try canonicalJson(json: js(o(a(srep["records"]).map(o).first { s($0["label"]) == label }!["record"])))
            }
            let roster = journalIn(c).processes
            let report = try sign("dev-phone/auth")
            let v = try verifySignerReport(log: log, reportJson: report,
                expectedChallengeJson: js(o(c["challenge"])), exportedRecordsJson: records, exportedProcesses: roster, nowMs: u(c["now_ms"]))
            try eq(v.process, verifierReportProcess(), "process")
            try eq(v.journal.records, 3, "records")
            try eq(v.journal.processes, UInt64(roster.count), "processes")
            try eq(v.processes.contains(verifierReportProcess()), true, "its own process in the verified roster")
            try reportError("processes_mismatch") {
                _ = try verifySignerReport(log: log, reportJson: report, expectedChallengeJson: js(o(c["challenge"])),
                    exportedRecordsJson: records, exportedProcesses: [verifierReportProcess()], nowMs: u(c["now_ms"]))
            }
            try eq(phone.requests.count, 1, "one request")
            try eq(phone.requests[0].purpose, .signerReport, "purpose")
            try eq(phone.requests[0].freshConfirmation, true, "a fresh confirmation")
            try reportError("bad_signature") { _ = try sign("dev-mac/auth") }
            #endif
        }
        // A manager's Station binding proof (delegated host-work III.5 (b);
        // Atem's answer on #120 comment 7207827118): Astation's three posted
        // examples through the encoding exports (each challenge read, its
        // digest, both signatures); each challenge read or refused, and a
        // Station's fresh one; each proof verified, or refused as
        // Report(code); each builder case as a StationBindingRequest (its
        // body the challenge); the immutable request's finishes, signed here
        // with CryptoKit (another body, another member: refused); and the
        // synchronous signer through the app's provider.
        let sbind = try load("r9-vectors-station-binding")
        func sbindLog(_ c: [String: Any]) throws -> MembershipLog {
            let at = HostClock(wallMs: u(c["now_ms"]), monoMs: 1000, bootId: "boot-1")
            let entries = a(sbind["entries"]).map(o)
            let chain = a(c["chain"]).map { label in js(entries.first { s($0["label"]) == s(label) }!["entry"]!) }
            let log = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + chain, now: at)
            if let freeze = c["freeze"] { _ = try log.extend(entries: [entry(s(freeze))], now: at) }
            return log
        }
        func sbindAction(_ a: BindingAction) -> String {
            switch a {
            case .bind: return "bind"
            case .transfer: return "transfer"
            case .unbind: return "unbind"
            }
        }
        func sbindExpected(_ e: ExpectedBinding) -> [String: Any] {
            switch e {
            case .neverBound: return ["state": "never_bound"]
            case let .bound(bindingId, version, owner):
                return ["state": "bound", "binding_id": bindingId, "version": version, "owner": owner]
            case let .unbound(bindingId, version, owner):
                return ["state": "unbound", "binding_id": bindingId, "version": version, "owner": owner]
            case let .released(bindingId, version, owner):
                return ["state": "released", "binding_id": bindingId, "version": version, "owner": owner]
            }
        }
        func sbindChallenge(_ c: StationBindingChallenge) -> [String: Any] {
            [
                "type": "atem-station-binding", "v": 1, "action": sbindAction(c.action), "origin": c.origin,
                "issuer": c.issuer, "subject": c.subject, "auth_time": c.authTime, "account_id": c.accountId,
                "genesis_hash": c.genesisHash, "head": ["seq": c.head.seq, "hash": c.head.hash] as [String: Any],
                "signer": c.signer, "expected_binding": sbindExpected(c.expectedBinding), "nonce": c.nonce,
                "issued_at": c.issuedAt, "expires_at": c.expiresAt,
            ]
        }
        func sbindOut(_ v: VerifiedStationBinding) -> [String: Any] {
            [
                "action": sbindAction(v.action), "signer": v.signer,
                "head": ["seq": v.head.seq, "hash": v.head.hash] as [String: Any], "at_head": v.atHead,
                "account_id": v.accountId, "genesis_hash": v.genesisHash, "issuer": v.issuer, "subject": v.subject,
                "auth_time": v.authTime, "expected_binding": sbindExpected(v.expectedBinding), "nonce": v.nonce,
                "expires_at": v.expiresAt,
            ]
        }
        func sbindClaims(_ e: [String: Any]) -> AuthClaims {
            AuthClaims(issuer: s(e["issuer"]), subject: s(e["subject"]), authTime: u(e["auth_time"]))
        }
        func sbindRequest(_ log: MembershipLog, _ c: [String: Any], _ challenge: [String: Any], _ key: String) throws -> StationBindingRequest {
            try StationBindingRequest(log: log, challengeJson: js(challenge), signer: s(c["signer"]), origin: s(c["station"]),
                expected: sbindClaims(o(c["expected"])), keyId: key, nowMs: u(c["now_ms"]))
        }
        check("station binding: Astation's examples") {
            let external = o(sbind["external"])
            for c in a(external["cases"]).map(o) {
                let challenge = o(c["challenge"])
                try eq(canon(sbindChallenge(try parseStationBindingChallenge(challengeJson: js(challenge)))), canon(challenge), s(challenge["action"]))
                let body = utf8(try canonicalJson(json: js(challenge)))
                let input = signingInput(label: .stationBinding, payload: body)
                try eq(hex(Data(SHA256.hash(data: input))), s(c["signing_input_sha256"]), "digest")
                for k in a(external["public_keys"]).map(o) {
                    let alg = s(k["alg"])
                    let pub = PublicKeyData(alg: alg == "ed25519" ? .ed25519 : .p256, raw: b64u(s(k["pub"])))
                    let sig = b64u(s(c["\(alg)_sig"]))
                    try verifySignature(key: pub, label: .stationBinding, payload: body, signature: sig)
                    try throwsCode("bad_signature") { try verifySignature(key: pub, label: .signerReport, payload: body, signature: sig) }
                }
            }
        }
        check("station binding: challenges") {
            for c in a(sbind["challenges"]).map(o) {
                guard let fields = c["fields"] as? [String: Any] else {
                    try reportError(s(c["code"])) { _ = try parseStationBindingChallenge(challengeJson: s(c["text"])) }
                    continue
                }
                try eq(canon(sbindChallenge(try parseStationBindingChallenge(challengeJson: s(c["text"])))), canon(fields), s(c["label"]))
            }
            let g = o(o(a(sbind["valid"])[0])["challenge"])
            let head = LogHead(seq: u(o(g["head"])["seq"]), hash: s(o(g["head"])["hash"]))
            func fresh(_ origin: String, _ action: BindingAction, _ expected: ExpectedBinding, _ expiresAt: UInt64) throws -> String {
                try stationBindingChallenge(action: action, origin: origin, claims: sbindClaims(g), accountId: s(g["account_id"]),
                    genesisHash: s(g["genesis_hash"]), head: head, signer: s(g["signer"]), expectedBinding: expected,
                    issuedAt: u(g["issued_at"]), expiresAt: expiresAt)
            }
            let expires = u(g["expires_at"])
            let one = try fresh("https://Station-Dev.agora.build/", .bind, .neverBound, expires)
            try eq(try canonicalJson(json: one), one, "canonical JSON")
            let first = try parseStationBindingChallenge(challengeJson: one)
            let second = try parseStationBindingChallenge(challengeJson: try fresh(s(g["origin"]), .bind, .neverBound, expires))
            try eq(first.origin, "https://station-dev.agora.build", "the Station normalized")
            try eq(first.nonce == second.nonce, false, "a fresh nonce each time")
            var same = sbindChallenge(first)
            same["nonce"] = g["nonce"]
            try eq(canon(same), canon(g), "the vectors' bind but its nonce")
            try reportError("malformed") { _ = try fresh(s(g["origin"]), .bind, .neverBound, expires + 1) }
            try reportError("malformed") { _ = try fresh(s(g["origin"]), .transfer, .neverBound, expires) }
            try reportError("malformed") {
                _ = try fresh(s(g["origin"]), .unbind, .bound(bindingId: "bind-0001", version: 1, owner: "ab00000000000000000000000009"), expires)
            }
        }
        check("station binding: proofs") {
            for c in a(sbind["valid"]).map(o) + a(sbind["invalid"]).map(o) {
                let verify = { try verifyStationBinding(log: try sbindLog(c), proofJson: s(c["proof"]),
                    expectedChallengeJson: js(o(c["challenge"])), nowMs: u(c["now_ms"])) }
                if let expect = c["expect"] as? [String: Any] {
                    try eq(canon(sbindOut(try verify())), canon(expect), s(c["label"]))
                } else {
                    try reportError(s(c["code"])) { _ = try verify() }
                }
            }
            var byCase: [String: [String: Any]] = [:]
            for c in a(sbind["valid"]).map(o) + a(sbind["invalid"]).map(o) { byCase[s(c["label"])] = c }
            try eq(s(byCase["demoted_manager"]!["code"]), "not_a_manager", "demoted_manager")
            try eq(s(byCase["high_s_signature"]!["code"]), "bad_signature", "high_s_signature")
            try eq(s(o(byCase["unbind_p256"]!["expect"])["action"]), "unbind", "unbind_p256")
        }
        check("station binding: the builder") {
            for c in a(sbind["builder"]).map(o) + a(sbind["request"]).map(o) {
                let build = { try sbindRequest(try sbindLog(c), c, o(c["challenge"]), "key") }
                guard let want = c["body_json"] as? String else {
                    try reportError(s(c["code"])) { _ = try build() }
                    continue
                }
                let request = try build()
                try eq(request.bodyJson(), want, s(c["label"]))
                try eq(canon(sbindChallenge(request.challenge())), canon(o(c["challenge"])), "\(s(c["label"])): the challenge shown")
            }
        }
        check("station binding: the immutable request") {
            #if canImport(CryptoKit)
            let managers = CryptoKitKeys()
            for name in ["dev-phone", "dev-mac", "dev-desk"] {
                let k = key(name, "auth")
                if s(k["alg"]) == "p256" { try managers.addP256("\(name)/auth", secret: unhex(s(k["secret_hex"]))) }
                else { try managers.addEd25519("\(name)/auth", seed: unhex(s(k["secret_hex"]))) }
            }
            for c in a(sbind["request"]).map(o) {
                let log = try sbindLog(c)
                let keyId = s(c["key"])
                let held = try sbindRequest(log, c, o(c["challenge"]), keyId)
                let body = held.bodyJson()
                let sr = held.signRequest()
                try eq(sr.purpose, .stationBinding, "purpose")
                try eq(sr.freshConfirmation, true, "a fresh confirmation")
                try eq(sr.label, s(o(c["sign_request"])["label"]), "label")
                try eq(sr.keyId, keyId, "key")
                try eq(sr.bodyJson, body, "the held body shown")
                try eq(hex(sr.input), hex(encodeFields(fields: [utf8(sr.label), utf8(body)])), "input")
                for f in a(c["finishes"]).map(o) {
                    var input = sr.input
                    if let over = f["over"] as? [String: Any] {
                        var other = o(c["challenge"])
                        other["nonce"] = s(over["nonce"])
                        input = try sbindRequest(log, c, other, keyId).signRequest().input
                    }
                    let signer = s(f["signed_with"])
                    let raw = try managers.sign(request: SignRequest(keyId: signer, purpose: .stationBinding,
                        freshConfirmation: true, label: sr.label, input: input, bodyJson: nil))
                    let sig = try managers.publicKey(keyId: signer).alg == .p256 ? lowS(raw) : raw
                    if let code = f["code"] {
                        try reportError(s(code)) { _ = try held.finish(signature: sig) }
                    } else {
                        try eq(try held.finish(signature: sig), "{\"body\":\(body),\"sig\":\"\(b64uString(sig))\"}", "\(s(c["label"])) \(s(f["label"]))")
                    }
                }
                try eq(held.bodyJson(), body, "the held body never changes")
            }
            #endif
        }
        check("station binding: the synchronous signer, through the app's provider") {
            #if canImport(CryptoKit)
            let c = o(a(sbind["request"])[0])
            let log = try sbindLog(c)
            let phone = CryptoKitKeys()
            try phone.addP256("dev-phone/auth", secret: unhex(s(key("dev-phone", "auth")["secret_hex"])))
            try phone.addP256("dev-mac/auth", secret: unhex(s(key("dev-mac", "auth")["secret_hex"])))
            func sign(_ keyId: String) throws -> String {
                try signStationBinding(provider: phone, log: log, challengeJson: js(o(c["challenge"])), signer: s(c["signer"]),
                    origin: s(c["station"]), expected: sbindClaims(o(c["expected"])), keyId: keyId, nowMs: u(c["now_ms"]))
            }
            let v = try verifyStationBinding(log: log, proofJson: try sign("dev-phone/auth"),
                expectedChallengeJson: js(o(c["challenge"])), nowMs: u(c["now_ms"]))
            try eq(v.atHead, true, "at the head")
            try eq(phone.requests.count, 1, "one request")
            try eq(phone.requests[0].purpose, .stationBinding, "purpose")
            try eq(phone.requests[0].freshConfirmation, true, "a fresh confirmation")
            try reportError("bad_signature") { _ = try sign("dev-mac/auth") }
            #endif
        }
        check("device list: a manager signs each action under a purpose that names it (R9.6 rule 4)") {
            #if canImport(CryptoKit)
            let mac = CryptoKitKeys()
            try mac.addP256("dev-mac/auth", secret: unhex(s(key("dev-mac", "auth")["secret_hex"])))
            // L plus host-b (P7_add_host_b), so a group can hold two hosts.
            let log = try logAfter(["P7_add_host_b"])
            let ek = o(o(byLabel["EK7_set"]!["entry"])["body"])
            let at: UInt64 = 1_793_620_800_000
            let group = GroupInfo(id: groupIds[1], name: "Truck and Genie", address: log.groupAddress(name: "Truck and Genie"),
                                      hosts: ["host-b", "host-a"], messaging: true, reposHash: nil)
            let setAction = try groupSetAction(group: group, signedAt: at + 8000)
            let encAction = try hostEncKeyAction(hostId: "host-a", hostTrustGen: 1, encKey: encKeyOf(ek["enc_key"]), encSigB64u: s(ek["enc_sig"]), retirePrevious: false, signedAt: at + 9000)
            let removeAction = try groupRemoveAction(groupId: group.id, signedAt: at + 10000)
            let steps: [(String, SigningPurpose, String)] = [
                (setAction, .group, "group_set"),
                (encAction, .hostEncKey, "host_enc_key"),
                (removeAction, .group, "group_remove"),
            ]
            for (action, purpose, name) in steps {
                try eq(try log.checkChange(actionJson: action, nowMs: at), nil, name)
                let body = try log.draftEntry(signer: "dev-mac", signedAt: at, actionJson: action)
                let p = EntryPublisher()
                try p.prepare(log: log, bodyJson: body)
                _ = try p.sign(provider: mac, keyId: "dev-mac/auth", cosignKit: nil)
                guard let sent = mac.requests.last else { throw Failure(description: "\(name): no signing request") }
                try eq(sent.purpose, purpose, name)
                try eq(sent.freshConfirmation, true, "\(name): a fresh confirmation")
                try eq(sent.bodyJson, body, "\(name): the confirmed body")
                try eq(sent.label, "atem-membership-entry-v1", name)
                guard case .committed = try p.replyStored(log: log, now: now) else { throw Failure(description: "\(name): not committed") }
                if name == "group_set" {
                    // The two hosts are in one live group whose messaging is on.
                    try eq(log.mayMessage(a: "host-a", b: "host-b"), true, name)
                    try eq(log.groupAddress(name: "Truck and Genie"), "Truck-and-Genie-2", name)
                }
            }
            try eq(log.head().seq, 10)
            // The group is gone for good; host-a has its key.
            try eq(log.groups().isEmpty, true)
            try eq(log.groupRemoved(groupId: group.id), true)
            try eq(log.mayMessage(a: "host-a", b: "host-b"), false)
            try eq(log.groupAddress(name: "Truck and Genie"), "Truck-and-Genie")
            let keysOf = log.hostEncKey(hostId: "host-a")!
            try eq(keysOf.current.encKid, try encKid(encKey: encKeyOf(ek["enc_key"])))
            try eq(keysOf.previous, nil)
            #endif
        }

        // ---------------------------- delegated host work: control records
        // r9-vectors-host-work-control: every record parses and verifies on
        // each of its chains as `checks` says (or its parse refuses it,
        // `parse_error`); the builders reproduce it byte for byte (a software
        // store, or the signing input and a signature); every sequence runs
        // through a ControlStateHandle (from its `initial` state when it has
        // one) with each step's per-effect results, the standing of its
        // record's principal and the parts it touched, and the state it
        // leaves, whole and in parts per principal (a handle never changes,
        // so a failed commit loses no effect); and a provider is asked under
        // the purpose the record's signer gives.
        let ctl = try load("r9-vectors-host-work-control")
        // The entries the control vectors carry themselves (a second
        // service's service_add, SO7), resolved by label in their chains as
        // L's are.
        for e in a(ctl["entries"]).map(o) { byLabel[s(e["label"])] = e }
        let ctlRecords = a(ctl["records"]).map(o)
        var ctlByLabel: [String: [String: Any]] = [:]
        for r in ctlRecords { ctlByLabel[s(r["label"])] = r }
        let controlFields: Set<String> = ["type", "v", "account_id", "genesis_hash", "origin", "feed_id", "principal", "principal_key",
                                          "signer", "action", "interrupt_running", "record_id", "issued_at", "about"]
        // The typed body of a record's body JSON (nil for a body it can't
        // express: a field the body doesn't have, or one it requires missing).
        func controlBodyOf(_ b: [String: Any]) -> ControlRecordBody? {
            if !Set(b.keys).isSubset(of: controlFields) { return nil }
            let about = o(b["about"])
            guard let origin = b["origin"] as? String else { return nil }
            guard let feedId = b["feed_id"] as? String else { return nil }
            guard let principalKey = b["principal_key"] as? String else { return nil }
            guard let integrationId = about["integration_id"] as? String else { return nil }
            return ControlRecordBody(
                accountId: s(b["account_id"]), genesisHash: s(b["genesis_hash"]),
                origin: origin, feedId: feedId,
                principal: s(b["principal"]), principalKey: principalKey,
                signer: s(b["signer"]), action: s(b["action"]),
                interruptRunning: b["interrupt_running"] as? Bool,
                recordId: s(b["record_id"]), issuedAt: u(b["issued_at"]),
                integrationId: integrationId, by: s(about["by"]))
        }
        // A test key by name: a member's auth key.
        func testKeyOf(_ name: String) -> (KeyAlg, Data, Data) {
            let k = o(o(keys[name])["auth"])
            let alg: KeyAlg = s(k["alg"]) == "p256" ? .p256 : .ed25519
            return (alg, unhex(s(k["pub_hex"])), unhex(s(k["secret_hex"])))
        }
        func verdictOf(_ chain: Any, _ got: ControlCheckInfo) -> [String: Any] {
            switch got {
            case let .valid(signer, keySeq, _):
                var v: [String: Any] = ["chain": chain, "verdict": "valid", "signer": signer]
                if let seq = keySeq { v["key_seq"] = seq }
                return v
            case let .pending(reason):
                return ["chain": chain, "verdict": "pending", "reason": reason]
            case let .refused(reason):
                return ["chain": chain, "verdict": "refused", "reason": reason]
            }
        }
        check("control records: every record parses and verifies on its chains as the vectors say") {
            var verdicts = 0
            // A service's auth_key: the file's `services` (svc-discord), else
            // the service_add among its own entries (svc-other, SO7).
            func serviceKey(_ principal: String) -> [String: Any] {
                let id = String(principal.dropFirst("service:".count))
                if let service = o(ctl["services"])[id] { return o(o(service)["auth_key"]) }
                let members = a(ctl["entries"]).compactMap { o(o(o($0)["entry"])["body"])["member"] as? [String: Any] }
                return o(members.first { ($0["device_id"] as? String) == id }!["auth_key"])
            }
            for r in ctlRecords {
                let label = s(r["label"])
                let json = js(r["record"]!)
                if let parseError = r["parse_error"] as? String {
                    try throwsCode(parseError) { _ = try parseControlRecord(recordJson: json) }
                    try throwsCode(parseError) { _ = try verifyControlRecord(log: try logL(), recordJson: json) }
                    continue
                }
                try eq(try parseControlRecord(recordJson: json), controlBodyOf(o(o(r["record"])["body"])), "\(label) body")
                let info = try signedObjectInfo(json: json)
                try eq(info.bodyJcs, s(r["jcs"]), label)
                try eq(hex(info.signingInput), s(r["signing_input_hex"]), label)
                try eq(hex(signingInput(label: .hostWorkControl, payload: utf8(s(r["jcs"])))), s(r["signing_input_hex"]), label)
                let checks = a(r["checks"]).map(o)
                if let r9 = r["r9_svc"] as? String {
                    let svc = serviceKey(s(o(o(r["record"])["body"])["principal"]))
                    try eq(try serviceKeyFingerprint(authKey: PublicKeyData(alg: .ed25519, raw: b64u(s(svc["pub"])))), r9, label)
                    let principalKey = s(o(o(r["record"])["body"])["principal_key"])
                    try eq(principalKey == r9, (checks[0]["reason"] as? String) != "key_mismatch", "\(label) principal_key")
                }
                for c in checks {
                    let chain = a(c["chain"]).map(s)
                    let log = try logAfter(chain)
                    let got = try verifyControlRecord(log: log, recordJson: json)
                    try eq(canon(verdictOf(a(c["chain"]), got)), canon(c), "\(label) on \(chain)")
                    if case let .valid(_, _, head) = got { try eq(head, log.head(), label) }
                    verdicts += 1
                }
            }
            if verdicts < 52 { throw Failure(description: "\(verdicts) verdicts") }
        }
        check("control records: the builders reproduce every record; a body the parse refuses is refused") {
            var built = 0
            var unbuilt: [String] = []
            for r in ctlRecords {
                let label = s(r["label"])
                guard let body = controlBodyOf(o(o(r["record"])["body"])) else {
                    // An unknown field, or no feed or integration.
                    let parseError = r["parse_error"] as? String
                    if parseError != "unknown_field" && parseError != "malformed" {
                        throw Failure(description: "\(label): \(parseError ?? "nil")")
                    }
                    unbuilt.append(label)
                    continue
                }
                let (alg, pub, secret) = testKeyOf(s(r["signed_with"]))
                let store = SoftwareKeyStore()
                if alg == .p256 { try store.insertP256(keyId: "k", secret: secret) } else { try store.insertEd25519(keyId: "k", seed: secret) }
                if let parseError = r["parse_error"] as? String {
                    try throwsCode(parseError) { _ = try buildControlRecord(provider: store.provider(), keyId: "k", body: body) }
                    try throwsCode(parseError) { _ = try controlRecordSigningInput(body: body) }
                    continue
                }
                try eq(hex(try controlRecordSigningInput(body: body)), s(r["signing_input_hex"]), label)
                let sig = b64u(s(o(r["record"])["sig"]))
                let signer = PublicKeyData(alg: alg, raw: pub)
                if (a(r["checks"]).map(o)[0]["reason"] as? String) == "bad_signature" {
                    try throwsCode("bad_signature") { _ = try controlRecordWithSignature(body: body, signerKey: signer, signature: sig) }
                    continue
                }
                let canonical = try canonicalJson(json: js(r["record"]!))
                try eq(try controlRecordWithSignature(body: body, signerKey: signer, signature: sig), canonical, label)
                try eq(try buildControlRecord(provider: store.provider(), keyId: "k", body: body), canonical, label)
                built += 1
            }
            if built < 44 { throw Failure(description: "\(built) built") }
            try eq(unbuilt, ["P3_no_feed", "P4_unknown_field", "P6_no_integration_id"])
        }
        func controlActionOf(_ action: ControlHostAction) -> [String: Any] {
            switch action {
            case let .revoke(principal): return ["type": "revoke", "principal": principal]
            case let .hold(principal): return ["type": "hold", "principal": principal]
            case let .release(principal): return ["type": "release", "principal": principal]
            case let .interrupt(principal, revocation): return ["type": "interrupt", "principal": principal, "revocation": revocation]
            case let .cover(principal, origin, feedId): return ["type": "cover", "principal": principal, "origin": origin, "feed_id": feedId]
            }
        }
        func resultCode(_ r: ControlResultKind) -> String {
            switch r {
            case .applied: return "applied"
            case .duplicate: return "duplicate"
            case .pending: return "pending"
            case .refused: return "refused"
            }
        }
        func effectCode(_ e: ControlEffectKind) -> String {
            switch e {
            case .revocation: return "revocation"
            case .interrupt: return "interrupt"
            case .hold: return "hold"
            case .release: return "release"
            case .cover: return "cover"
            }
        }
        func controlAppliedOf(_ applied: ControlApplied) -> [String: Any] {
            // Each effect: `why` (O5) only when there is one.
            let effects: [[String: Any]] = applied.effects.map { e in
                var m: [String: Any] = ["effect": effectCode(e.effect), "result": resultCode(e.result)]
                if let why = e.why { m["why"] = why }
                return m
            }
            var out: [String: Any] = ["result": resultCode(applied.result), "effects": effects, "actions": applied.actions.map(controlActionOf), "evidence": applied.evidence]
            // Why it is pending, refused or evidence: present exactly then.
            if let why = applied.why { out["why"] = why }
            return out
        }
        func ctlPos(_ v: Any?) -> ControlFeedPos? {
            guard let p = v as? [String: Any] else { return nil }
            return ControlFeedPos(origin: s(p["origin"]), feedId: s(p["feed_id"]), feedSeq: u(p["feed_seq"]))
        }
        // A standing as the vectors write it: `revoked` and `coverage` only when there are.
        func controlStandingOf(_ standing: ControlStanding) -> [String: Any] {
            var out: [String: Any] = ["held": standing.held, "interrupted": standing.interrupted]
            if let revoked = standing.revoked { out["revoked"] = revoked }
            if let coverage = standing.coverage { out["coverage"] = ["origin": coverage.origin, "feed_id": coverage.feedId] }
            return out
        }
        func controlPartsOf(_ state: ControlStateHandle) -> [ControlStatePart] {
            state.principals().map { ControlStatePart(principal: $0, partJson: state.part(principal: $0)!) }
        }
        check("control records: every sequence's per-effect results, standing and state through ControlStateHandle") {
            for q in a(ctl["sequences"]).map(o) {
                let label = s(q["label"])
                var state = ControlStateHandle(log: try logL())
                if let initial = q["initial"] {
                    state = try ControlStateHandle.fromJson(log: try logL(), stateJson: try canonicalJson(json: js(initial)))
                }
                for (i, step) in a(q["steps"]).map(o).enumerated() {
                    let r = ctlByLabel[s(step["record"])]!
                    let principal = s(o(o(r["record"])["body"])["principal"])
                    let record = js(r["record"]!)
                    let t = try state.apply(recordJson: record, log: try logAfter(a(step["chain"]).map(s)), pos: ctlPos(step["pos"]))
                    try eq(canon(controlAppliedOf(t.applied)), canon(o(step["expect"])), "\(label) step \(i + 1)")
                    try eq(canon(controlStandingOf(t.next.standing(principal: principal))), canon(o(step["standing"])), "\(label) step \(i + 1) standing")
                    let changed = state.part(principal: principal) != t.next.part(principal: principal)
                    try eq(t.touched, changed ? [principal] : [], "\(label) step \(i + 1) touched")
                    state = t.next
                }
                let text = try canonicalJson(json: js(q["state"]!))
                try eq(state.toJson(), text, label)
                try eq(try ControlStateHandle.fromJson(log: try logL(), stateJson: text).toJson(), text, label)
                try eq(try controlStateFromParts(log: try logL(), parts: controlPartsOf(state)).state.toJson(), text, "\(label) from its parts")
            }
            // Only its own device list's state, exactly as written.
            let text = try canonicalJson(json: js(o(a(ctl["sequences"])[0])["state"]!))
            try throwsCode("account_mismatch") { _ = try ControlStateHandle.fromJson(log: try logL(), stateJson: text.replacingOccurrences(of: "\"acct-test-1\"", with: "\"acct-other\"")) }
            try throwsCode("unsupported_version") { _ = try ControlStateHandle.fromJson(log: try logL(), stateJson: text.replacingOccurrences(of: "\"v\":2", with: "\"v\":1")) }
            try throwsCode("malformed") { _ = try ControlStateHandle.fromJson(log: try logL(), stateJson: "[") }
        }
        check("control records: a state's parts per principal load in any order, only as written") {
            // Q17 holds two services' parts.
            let q = a(ctl["sequences"]).map(o).first { s($0["label"]) == "Q17_record_ids_per_principal" }!
            let state = try ControlStateHandle.fromJson(log: try logL(), stateJson: try canonicalJson(json: js(q["state"]!)))
            let parts = controlPartsOf(state)
            try eq(parts.map { $0.principal }, ["service:svc-discord", "service:svc-other"])
            for part in parts {
                try eq(part.partJson, try canonicalJson(json: js(o(o(q["state"])["principals"])[part.principal]!)), part.principal)
            }
            try eq(try controlStateFromParts(log: try logL(), parts: parts.reversed()).state.toJson(), state.toJson(), "any order")
            try eq(try controlStateFromParts(log: try logL(), parts: []).state.toJson(), ControlStateHandle(log: try logL()).toJson(), "none")
            try eq(state.part(principal: "service:svc-none"), nil)
            try eq(canon(controlStandingOf(state.standing(principal: "member:dev-mac"))), canon(["held": false, "interrupted": false] as [String: Any]))
            try throwsCode("stored_invalid") { _ = try controlStateFromParts(log: try logL(), parts: [parts[0], parts[0]]) }
            try throwsCode("malformed") { _ = try controlStateFromParts(log: try logL(), parts: [ControlStatePart(principal: "service:svc-discord", partJson: "{")]) }
            // A key that names no service.
            try throwsCode("stored_invalid") { _ = try controlStateFromParts(log: try logL(), parts: [ControlStatePart(principal: "host:host-a", partJson: parts[0].partJson)]) }
            try throwsCode("stored_invalid") { _ = try controlStateFromParts(log: try logL(), parts: [ControlStatePart(principal: "member:dev-mac", partJson: parts[0].partJson)]) }
            try throwsCode("stored_invalid") { _ = try controlStateFromParts(log: try logL(), parts: [ControlStatePart(principal: "svc-discord", partJson: parts[0].partJson)]) }
            // A part whose device list can't be read might be this list's: it fails.
            try throwsCode("stored_invalid") { _ = try controlStateFromParts(log: try logL(), parts: [ControlStatePart(principal: "service:svc-other", partJson: parts[1].partJson.replacingOccurrences(of: s(ctl["genesis_hash"]), with: "zz"))]) }
            // Each part names its device list: another list's (an earlier pairing's
            // leftovers) is skipped and reported for deletion, this list's loads.
            let otherAccount = ControlStatePart(principal: "service:svc-discord", partJson: parts[0].partJson.replacingOccurrences(of: "\"acct-test-1\"", with: "\"acct-other\""))
            let otherGenesis = ControlStatePart(principal: "service:svc-other", partJson: parts[1].partJson.replacingOccurrences(of: s(ctl["genesis_hash"]), with: String(repeating: "11", count: 32)))
            let mixed = try controlStateFromParts(log: try logL(), parts: [otherGenesis, parts[0]])
            try eq(mixed.foreign, ["service:svc-other"])
            try eq(mixed.state.principals(), ["service:svc-discord"])
            try eq(mixed.state.part(principal: "service:svc-discord"), parts[0].partJson)
            let foreign = try controlStateFromParts(log: try logL(), parts: [otherAccount, otherGenesis])
            try eq(foreign.foreign, ["service:svc-discord", "service:svc-other"])
            try eq(foreign.state.toJson(), ControlStateHandle(log: try logL()).toJson())
        }
        check("control records: a failed commit loses no effect (apply leaves its handle as it was)") {
            let state = ControlStateHandle(log: try logL())
            let before = state.toJson()
            let record = js(ctlByLabel["S5_revoke_interrupt"]!["record"]!)
            let station = o(o(ctl["stations"])["A"])
            let pos = ControlFeedPos(origin: s(station["origin"]), feedId: s(station["feed_id"]), feedSeq: 1)
            let first = try state.apply(recordJson: record, log: try logL(), pos: pos)
            try eq(first.applied.actions.count, 2)
            // The caller's transaction failed: apply again to the handle it kept.
            try eq(state.toJson(), before)
            let again = try state.apply(recordJson: record, log: try logL(), pos: pos)
            try eq(canon(controlAppliedOf(again.applied)), canon(controlAppliedOf(first.applied)), "the same results and actions")
            try eq(again.next.toJson(), first.next.toJson())
            // Committed: the next state goes on, and the record is a duplicate.
            let after = try again.next.apply(recordJson: record, log: try logL(), pos: pos)
            try eq(resultCode(after.applied.result), "duplicate")
        }
        check("control records: a Station's service key signs with no confirmation, a native manager's asks a fresh one") {
            #if canImport(CryptoKit)
            let station = CryptoKitKeys()
            try station.addEd25519("svc-discord/auth", seed: unhex(s(key("svc-discord", "auth")["secret_hex"])))
            try station.addP256("dev-mac/auth", secret: unhex(s(key("dev-mac", "auth")["secret_hex"])))
            let cases: [(String, String, SigningPurpose)] = [
                ("S1_cover", "svc-discord/auth", .serviceControl),
                ("S4_revoke", "svc-discord/auth", .serviceControl),
                ("M1_revoke", "dev-mac/auth", .controlRecord),
                ("M2_interrupt", "dev-mac/auth", .controlRecord),
            ]
            for (label, keyId, purpose) in cases {
                let r = ctlByLabel[label]!
                let made = try buildControlRecord(provider: station, keyId: keyId, body: controlBodyOf(o(o(r["record"])["body"]))!)
                guard let sent = station.requests.last else { throw Failure(description: "\(label): no signing request") }
                try eq(sent.purpose, purpose, label)
                try eq(sent.freshConfirmation, purpose == .controlRecord, label)
                try eq(sent.bodyJson, s(r["jcs"]), label)
                try eq(sent.label, "atem-host-work-control-v1", label)
                // CryptoKit's signatures are randomized: the record verifies as the vector's.
                let last = a(r["checks"]).map(o).last!
                let got = try verifyControlRecord(log: try logAfter(a(last["chain"]).map(s)), recordJson: made)
                try eq(canon(verdictOf(a(last["chain"]), got)), canon(last), label)
            }
            #endif
        }

        // ------------------------------- delegated host work: the Station's side
        // r9-control-ack-*: every acknowledgment fixture through AckLedgerHandle
        // as a Station persists it (each call's next state committed before the
        // reports go, adopted after; restarts reload the committed state;
        // replicas serialized); a call never changes its handle; the relay
        // builders and readers agree; the Portal's statuses in their classes.
        func intentOf(_ i: ReportIntentInfo) -> [String: Any] {
            let report: [String: Any]
            switch i.report {
            case let .revocationApplied(integrationId, host, recordId):
                report = ["kind": "revocation_applied", "integration_id": integrationId, "host": host, "record_id": recordId]
            case let .revoked(integrationId, outcome, pendingHosts):
                report = ["kind": "revoked", "integration_id": integrationId, "outcome": outcome, "pending_hosts": pendingHosts]
            }
            return ["not_before": i.notBefore, "report": report, "report_id": i.reportId]
        }
        func alertOf(_ alert: LedgerAlertInfo) -> [String: Any] {
            switch alert {
            case let .reportRefused(reportId): return ["kind": "report_refused", "report_id": reportId]
            case let .reportingStopped(clientId): return ["kind": "reporting_stopped", "client_id": clientId]
            case let .reportsDropped(clientId, dropped): return ["kind": "reports_dropped", "client_id": clientId, "dropped": dropped]
            }
        }
        func answerOf(_ answer: ReportAnswerKind) -> String {
            switch answer {
            case .confirm: return "confirm"
            case .retry: return "retry"
            case .refuse: return "refuse"
            case .stopReporting: return "stop_reporting"
            }
        }
        func linkOf(_ v: Any?) -> LinkAssociationInfo {
            let l = o(v)
            return LinkAssociationInfo(accountId: s(l["account_id"]), genesisHash: s(l["genesis_hash"]), hostId: s(l["host_id"]),
                                       hostTrustGen: u(l["host_trust_gen"]), connectionId: s(l["connection_id"]))
        }
        func ctlRecord(_ label: String) -> String { js(ctlByLabel[label]!["record"]!) }
        let ackNames = try FileManager.default.contentsOfDirectory(atPath: dir.path)
            .filter { $0.hasPrefix("r9-control-ack-") && $0.hasSuffix(".json") }
            .map { String($0.dropLast(5)) }
            .sorted()
        for name in ackNames {
            check("Station acks: \(name) through AckLedgerHandle") {
                try eq(ackNames.count, 8, "the acknowledgment fixtures")
                let f = try load(name)
                let setup = o(f["setup"])
                let st = o(setup["station"])
                let links = o(setup["links"])
                var ledger = try AckLedgerHandle(origin: s(st["origin"]), accountId: s(st["account_id"]), genesisHash: s(st["genesis_hash"]))
                var committed = ledger.toJson()
                var now = u(setup["station_now_ms"])
                var clientId = setup["report_client_id"] as? String
                func input(_ on: AckLedgerHandle, _ step: [String: Any]) throws -> AckTransition? {
                    if let label = step["control_record"] {
                        // No revoked_at_ms: no authenticated original time.
                        let at = step["revoked_at_ms"].map { u($0) }
                        return try on.record(recordJson: ctlRecord(s(label)), revokedAtMs: at, coveredHosts: a(step["covered_hosts"]).map(s), nowMs: now)
                    }
                    if let principal = step["learn_revoked_at"] {
                        let at = u(step["revoked_at_ms"])
                        if let refused = step["refused"] {
                            try throwsCode(s(refused)) { _ = try on.learnRevokedAt(principal: s(principal), revokedAtMs: at, nowMs: now) }
                            return nil
                        }
                        return try on.learnRevokedAt(principal: s(principal), revokedAtMs: at, nowMs: now)
                    }
                    if let message = step["control_ack"] {
                        let link = linkOf(links[s(step["link"])])
                        if let refused = step["refused"] {
                            try throwsCode(s(refused)) { _ = try on.ack(link: link, ackJson: js(message), nowMs: now) }
                            return nil
                        }
                        return try on.ack(link: link, ackJson: js(message), nowMs: now)
                    }
                    if step["tick"] != nil { return on.tick(nowMs: now) }
                    throw Failure(description: "not an input: \(canon(step))")
                }
                func made(_ t: AckTransition, _ step: [String: Any]) throws {
                    try eq(t.made.map { $0.reportId }, a(step["made"]).map(s), "\(name) made")
                    try eq(t.alerts, [LedgerAlertInfo](), "\(name) alerts")
                }
                func commit(_ t: AckTransition) {
                    committed = t.next.toJson()
                    ledger = t.next
                }
                func sendable(_ id: String) throws {
                    if !ledger.pendingReports().contains(where: { $0.reportId == id }) {
                        throw Failure(description: "\(id) is not sendable")
                    }
                }
                // A branch is another history from the committed state, kept
                // apart: its steps between a save and a restore of the Station.
                func flat(_ steps: [Any]) -> [[String: Any]] {
                    steps.map(o).flatMap { step -> [[String: Any]] in
                        guard let inner = step["branch"] else { return [step] }
                        return [["branch_start": true]] + flat(a(inner)) + [["branch_end": true]]
                    }
                }
                var saved: [(AckLedgerHandle, String, UInt64, String?)] = []
                for step in flat(a(f["steps"])) {
                    if step["control_record"] != nil || step["control_ack"] != nil || step["learn_revoked_at"] != nil || step["tick"] != nil {
                        if let t = try input(ledger, step) {
                            try made(t, step)
                            if (step["commit"] as? Bool) != false { commit(t) }
                        }
                    } else if let inner = step["replica"].map(o) {
                        let t1 = try input(try AckLedgerHandle.fromJson(stateJson: committed), inner)!
                        let t2 = try input(try AckLedgerHandle.fromJson(stateJson: committed), inner)!
                        try eq(t1.next.toJson(), t2.next.toJson(), "\(name) replicas' states")
                        try eq(t1.made, t2.made, "\(name) replicas' intents")
                        try made(t1, inner)
                        commit(t1)
                        let lost = try input(try AckLedgerHandle.fromJson(stateJson: committed), inner)!
                        try eq(lost.made, [ReportIntentInfo](), "\(name) the replica that lost")
                    } else if let inner = step["either_order"] {
                        // Two Stations take the two inputs in either order: the
                        // same next state and the same reports; the first commits.
                        func both(_ x: [String: Any], _ y: [String: Any]) throws -> (AckLedgerHandle, [String]) {
                            let t1 = try input(try AckLedgerHandle.fromJson(stateJson: committed), x)!
                            let t2 = try input(t1.next, y)!
                            return (t2.next, (t1.made + t2.made).map { $0.reportId })
                        }
                        let pair = a(inner).map(o)
                        let (n1, m1) = try both(pair[0], pair[1])
                        let (n2, m2) = try both(pair[1], pair[0])
                        try eq(n1.toJson(), n2.toJson(), "\(name) either order's states")
                        try eq(m1, m2, "\(name) either order's reports")
                        try eq(m1, a(step["made"]).map(s), "\(name) made")
                        committed = n1.toJson()
                        ledger = n1
                    } else if step["branch_start"] != nil {
                        saved.append((ledger, committed, now, clientId))
                        ledger = try AckLedgerHandle.fromJson(stateJson: committed)
                    } else if step["branch_end"] != nil {
                        (ledger, committed, now, clientId) = saved.removeLast()
                    } else if let want = step["expect_start"] {
                        // Each revocation's start, as the state keeps it.
                        let state = o(try JSONSerialization.jsonObject(with: Data(ledger.toJson().utf8)))
                        let starts = o(state["revocations"]).mapValues { o($0)["revoked_at_ms"]! }
                        try eq(canon(starts), canon(want), "\(name) starts")
                    } else if let ms = step["advance_ms"] {
                        now += u(ms)
                    } else if step["restart"] != nil {
                        ledger = try AckLedgerHandle.fromJson(stateJson: committed)
                        try eq(ledger.toJson(), committed, "\(name) restart")
                    } else if let want = step["expect_report"] {
                        try eq(canon(ledger.pendingReports().map(intentOf)), canon(want), "\(name) reports")
                    } else if let id = step["confirm"] {
                        try sendable(s(id))
                        commit(ledger.confirm(reportId: s(id)))
                    } else if let fl = step["report_failure"].map(o) {
                        let id = s(fl["report_id"])
                        try sendable(id)
                        let answer = fl["status"] is String ? "retry" : answerOf(reportAnswer(status: UInt16(u(fl["status"]))))
                        try eq(answer, s(fl["answer"]), "\(name) answer")
                        let t: AckTransition?
                        switch answer {
                        case "refuse": t = ledger.refuse(reportId: id)
                        case "stop_reporting": t = try ledger.stopReporting(clientId: clientId!)
                        default: t = nil
                        }
                        let alerts: [[String: Any]] = t?.alerts.map(alertOf) ?? []
                        try eq(canon(alerts), canon(fl["alerts"] ?? [Any]()), "\(name) alerts")
                        if let t = t { commit(t) }
                    } else if let labels = step["expect_resign_alerts"] {
                        let want = a(labels).map { s(o(o(ctlByLabel[s($0)]!["record"])["body"])["record_id"]) }.sorted()
                        try eq(ledger.resignAlerts(), want, "\(name) resign alerts")
                    } else if let want = step["expect_counts"] {
                        // The ledger's counts, as its state writes them (`done`).
                        let state = o(try JSONSerialization.jsonObject(with: Data(ledger.toJson().utf8)))
                        try eq(canon(state["done"]!), canon(want), "\(name) counts")
                    } else if let want = step["expect_dropped"] {
                        try eq(ledger.droppedReports(), a(want).map(s), "\(name) dropped")
                    } else if let want = step["expect_refused"] {
                        try eq(ledger.refusedReports(), a(want).map(s), "\(name) refused")
                    } else if let id = step["resume_reporting"] {
                        clientId = s(id)
                        let t = try ledger.resumeReporting(clientId: s(id))
                        try eq(canon(t.alerts.map(alertOf)), canon(step["alerts"]!), "\(name) resume alerts")
                        try eq(t.made, [ReportIntentInfo](), "\(name) resume")
                        commit(t)
                    } else if let want = step["expect_stopped"] {
                        // The stopped report client ID, or false.
                        let id = want as? String
                        if id == nil { try eq(want as! Bool, false, "\(name) stopped") }
                        try eq(ledger.stoppedClientId(), id, "\(name) stopped")
                        try eq(ledger.reportingStopped(), id != nil, "\(name) stopped")
                    } else if step["expect_portal"] == nil {
                        // expect_portal is the Portal's side: no Portal model here.
                        throw Failure(description: "unknown step \(canon(step))")
                    }
                }
            }
        }
        // The snapshot checker (Astation #114, items 2 and 6): every case of
        // the control vectors' `snapshots` through
        // checkControlSnapshotConsistency, and its input refused outside its
        // grammar.
        func snapshotOut(_ answer: ControlSnapshotConsistency) -> [String: Any] {
            switch answer {
            case .consistent:
                return ["consistent": true]
            case let .inconsistent(index, code, principal, recordId, reason, effect):
                var v: [String: Any] = ["consistent": false, "index": index, "code": code, "principal": principal]
                if let id = recordId { v["record_id"] = id }
                if let r = reason { v["reason"] = r }
                if let e = effect { v["effect"] = e }
                return v
            }
        }
        func snapshotRun(_ c: [String: Any], origin: String? = nil, candidate: String? = nil, snapshot: [String]? = nil,
                         marks: [ControlSnapshotMark]? = nil, covered: [String]? = nil,
                         provisioned: [String]? = nil) throws -> ControlSnapshotConsistency {
            let defaultMarks = o(c["marks"]).map { ControlSnapshotMark(principal: $0.key, markMs: u($0.value)) }
            return try checkControlSnapshotConsistency(
                log: logAfter(a(c["chain"]).map(s)), origin: origin ?? s(c["origin"]),
                candidateFeedId: candidate ?? s(c["candidate_feed_id"]),
                retainedJson: a(c["retained"]).map { ctlRecord(s($0)) },
                snapshotJson: snapshot ?? a(c["snapshot"]).map { ctlRecord(s($0)) },
                marks: marks ?? defaultMarks, covered: covered ?? a(c["covered"]).map(s),
                provisioned: provisioned ?? a(c["provisioned"]).map(s))
        }
        check("control snapshots: every case through checkControlSnapshotConsistency") {
            let cases = a(ctl["snapshots"]).map(o)
            try eq(cases.count >= 8, true, "snapshot cases")
            for c in cases {
                try eq(canon(snapshotOut(try snapshotRun(c))), canon(c["expect"]!), s(c["label"]))
            }
            try eq(cases.contains { (o($0["expect"])["code"] as? String) == "coverage_dropped" }, true, "a coverage_dropped case")
            let n1 = cases.first { s($0["label"]) == "N1_retained_native_revoke" }!
            let mark = ControlSnapshotMark(principal: "service:svc-discord", markMs: u(o(n1["marks"])["service:svc-discord"]))
            try throwsCode("unknown_field") { _ = try snapshotRun(n1, snapshot: [ctlRecord("A2_cover"), ctlRecord("P4_unknown_field")]) }
            try throwsCode("malformed") { _ = try snapshotRun(n1, origin: s(n1["origin"]) + "/") }
            try throwsCode("malformed") { _ = try snapshotRun(n1, candidate: s(n1["candidate_feed_id"]).uppercased()) }
            try throwsCode("malformed") { _ = try snapshotRun(n1, marks: [mark, mark]) }
            try throwsCode("malformed") { _ = try snapshotRun(n1, marks: [ControlSnapshotMark(principal: "member:dev-mac", markMs: 1)]) }
            try throwsCode("malformed") { _ = try snapshotRun(n1, covered: ["service:svc-discord", "service:svc-discord"]) }
            try throwsCode("malformed") { _ = try snapshotRun(n1, provisioned: ["host:host-a"]) }
            try throwsCode("malformed") { _ = try snapshotRun(n1, provisioned: ["service:svc-discord", "service:svc-discord"]) }
        }
        // A current manager's re-signed copy of a former manager's stop
        // (r9-vectors-resigned-copy; host-work-v1 §11.1, condition (c)):
        // each case through checkResignedCopy (the copy, or Invalid with the
        // copy check's code and detail), and the snapshots the effect-only
        // checker passes whose stop the copy check refuses.
        let rcopy = try load("r9-vectors-resigned-copy")
        func rcopyLog(_ c: [String: Any]) throws -> MembershipLog {
            let at = HostClock(wallMs: u(c["now_ms"]), monoMs: 1000, bootId: "boot-1")
            let entries = a(rcopy["entries"]).map(o)
            let chain = a(c["chain"]).map { label in js(entries.first { s($0["label"]) == s(label) }!["entry"]!) }
            let log = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + chain, now: at)
            if let freeze = c["freeze"] { _ = try log.extend(entries: [entry(s(freeze))], now: at) }
            return log
        }
        func rcopyRecord(_ label: Any?) -> String {
            js(a(rcopy["records"]).map(o).first { s($0["label"]) == s(label) }!["record"]!)
        }
        func copyRefusal(_ f: () throws -> Void) throws -> [String: Any] {
            do {
                try f()
            } catch let AtemError.Invalid(code, detail) {
                var out: [String: Any] = ["code": code]
                if !detail.isEmpty { out["detail"] = detail }
                return out
            }
            throw Failure(description: "expected a refusal, nothing thrown")
        }
        check("resigned copy: every record verifies on its chains as `checks` says") {
            var verdicts = 0
            let nowMs = o(a(rcopy["cases"])[0])["now_ms"]!
            for r in a(rcopy["records"]).map(o) {
                let label = s(r["label"])
                let json = js(r["record"]!)
                if let parseError = r["parse_error"] as? String {
                    try throwsCode(parseError) { _ = try verifyControlRecord(log: try logL(), recordJson: json) }
                    continue
                }
                for c in a(r["checks"]).map(o) {
                    let log = try rcopyLog(["chain": c["chain"]!, "now_ms": nowMs])
                    // The file's verdicts name the signer only (no key_seq).
                    var got = verdictOf(a(c["chain"]), try verifyControlRecord(log: log, recordJson: json))
                    got["key_seq"] = nil
                    try eq(canon(got), canon(c), "\(label) on \(a(c["chain"]).map(s))")
                    verdicts += 1
                }
            }
            if verdicts < 84 { throw Failure(description: "\(verdicts) verdicts") }
        }
        check("resigned copy: every case through checkResignedCopy") {
            try eq(resignedCopyCodes(), a(rcopy["codes"]).map(s), "codes")
            var codes = Set<String>()
            for c in a(rcopy["cases"]).map(o) {
                let judge = { try checkResignedCopy(log: try rcopyLog(c), originalJson: s(c["original_json"]),
                    copyJson: s(c["copy_json"]), candidateFeedId: s(c["candidate_feed_id"])) }
                guard let expect = c["expect"] as? [String: Any] else {
                    let got = try copyRefusal { _ = try judge() }
                    var want: [String: Any] = ["code": s(c["code"])]
                    if let detail = c["detail"] { want["detail"] = s(detail) }
                    try eq(canon(got), canon(want), s(c["label"]))
                    codes.insert(s(got["code"]))
                    continue
                }
                let v = try judge()
                let out: [String: Any] = ["original_record_id": v.originalRecordId, "copy_record_id": v.copyRecordId,
                    "signer": v.signer, "principal": v.principal, "action": v.action, "feed": v.feed]
                try eq(canon(out), canon(expect), s(c["label"]))
            }
            try eq(codes.sorted(), a(rcopy["codes"]).map(s).sorted(), "every code")
        }
        check("resigned copy: the snapshot checker passes what the copy check refuses") {
            for p in a(rcopy["checker_passes"]).map(o) {
                let snap = o(p["snapshot"])
                let marks = o(snap["marks"]).map { ControlSnapshotMark(principal: $0.key, markMs: u($0.value)) }
                let answer = try checkControlSnapshotConsistency(log: try rcopyLog(p), origin: s(snap["origin"]),
                    candidateFeedId: s(snap["candidate_feed_id"]), retainedJson: a(snap["retained"]).map(rcopyRecord),
                    snapshotJson: a(snap["snapshot"]).map(rcopyRecord), marks: marks, covered: a(snap["covered"]).map(s),
                    provisioned: a(snap["provisioned"]).map(s))
                try eq(canon(snapshotOut(answer)), canon(snap["expect"]!), "\(s(p["label"])): consistent")
                let got = try copyRefusal { _ = try checkResignedCopy(log: try rcopyLog(p), originalJson: rcopyRecord(p["original"]),
                    copyJson: rcopyRecord(p["copy"]), candidateFeedId: s(p["candidate_feed_id"])) }
                try eq(canon(got), canon(["code": s(p["code"]), "detail": s(p["detail"])]), "\(s(p["label"])): refused as a copy")
            }
        }
        check("Station acks: a call never changes its handle; the state loads only as written") {
            let f = try load("r9-control-ack-per-effect")
            let setup = o(f["setup"])
            let st = o(setup["station"])
            let linkB = linkOf(o(setup["links"])["host-b"])
            let nowMs: UInt64 = 1_793_620_940_000
            let l = try AckLedgerHandle(origin: s(st["origin"]), accountId: s(st["account_id"]), genesisHash: s(st["genesis_hash"]))
                .record(recordJson: ctlRecord("S4_revoke"), revokedAtMs: 1_793_620_903_000, coveredHosts: ["host-b", "host-c"], nowMs: nowMs).next
            let before = l.toJson()
            let ack = js(o(a(f["steps"])[6])["control_ack"]!)
            let t1 = try l.ack(link: linkB, ackJson: ack, nowMs: nowMs)
            let t2 = try l.ack(link: linkB, ackJson: ack, nowMs: nowMs)
            // The commit failed: the handle is as it was, and the same call again gives the same.
            try eq(l.toJson(), before)
            try eq(t1.next.toJson(), t2.next.toJson())
            try eq(t1.made, t2.made)
            try eq(t1.made.count, 1)
            let id = t1.made[0].reportId
            try eq(t1.next.refuse(reportId: id).alerts, [LedgerAlertInfo.reportRefused(reportId: id)])
            try eq(t1.next.pendingReports().count, 1)
            let stopped = try t1.next.stopReporting(clientId: "station-1").next
            try eq(stopped.reportingStopped(), true)
            try eq(stopped.stoppedClientId(), "station-1")
            try eq(stopped.pendingReports(), [ReportIntentInfo]())
            try eq(t1.next.reportingStopped(), false)
            // The same report client ID keeps every report; another drops them.
            try eq(try stopped.resumeReporting(clientId: "station-1").next.pendingReports(), t1.next.pendingReports())
            let other = try stopped.resumeReporting(clientId: "station-2")
            try eq(other.alerts, [LedgerAlertInfo.reportsDropped(clientId: "station-1", dropped: [id])])
            try eq(other.next.droppedReports(), [id])
            try eq(other.next.droppedClientIds(), ["station-1"])
            try throwsCode("malformed") { _ = try l.stopReporting(clientId: "a b") }
            let text = t1.next.toJson()
            try eq(try AckLedgerHandle.fromJson(stateJson: text).toJson(), text)
            try throwsCode("malformed") { _ = try AckLedgerHandle.fromJson(stateJson: "[") }
            try throwsCode("unsupported_version") { _ = try AckLedgerHandle.fromJson(stateJson: text.replacingOccurrences(of: "\"v\":1", with: "\"v\":2")) }
            try throwsCode("stored_invalid") { _ = try AckLedgerHandle.fromJson(stateJson: "{\"extra\":1," + text.dropFirst()) }
            try throwsCode("malformed") { _ = try AckLedgerHandle(origin: "https://Station-dev.agora.build/", accountId: s(st["account_id"]), genesisHash: s(st["genesis_hash"])) }
            var noConnection = linkB
            noConnection.connectionId = ""
            try throwsCode("incomplete_link") { _ = try l.ack(link: noConnection, ackJson: ack, nowMs: nowMs) }
            try throwsCode("not_the_link") { _ = try l.ack(link: linkB, ackJson: ack.replacingOccurrences(of: "host-b", with: "host-c"), nowMs: nowMs) }
            try throwsCode("unknown_field") { _ = try l.record(recordJson: ctlRecord("P4_unknown_field"), revokedAtMs: 0, coveredHosts: [], nowMs: nowMs) }
            try throwsCode("malformed") { _ = try l.learnRevokedAt(principal: "service:svc-discord", revokedAtMs: 9_007_199_254_740_992, nowMs: nowMs) }
            try throwsCode("unknown_revocation") { _ = try l.learnRevokedAt(principal: "service:svc-other", revokedAtMs: 0, nowMs: nowMs) }
        }
        check("Station calls: fixture acks read and write back; pages, heads and fetches round-trip; builders refuse what readers refuse") {
            for name in ackNames {
                for step in a(try load(name)["steps"]).map(o) {
                    let inner = step["replica"].map(o) ?? step
                    guard let msg = inner["control_ack"] else { continue }
                    guard case let .controlAck(ack) = try relayDecodeToStation(message: js(msg)) else {
                        throw Failure(description: "\(name): not an ack")
                    }
                    try eq(try canonicalJson(json: relayControlAck(ack: ack)), try canonicalJson(json: js(msg)), name)
                }
            }
            let station = o(o(ctl["stations"])["A"])
            let origin = s(station["origin"])
            let feed = s(station["feed_id"])
            // Correlation: the call's id is the caller's, a lowercase UUID v4.
            let request = "5d0e9a3c-2b1f-4c8d-9e7a-6b5c4d3e2f10"
            try eq(try relayDecodeToStation(message: relayControlSync(requestId: request, origin: origin, feedId: feed, after: 7)), .controlSync(requestId: request, origin: origin, feedId: feed, after: 7))
            try eq(try relayDecodeToStation(message: relayControlSync(requestId: request, origin: origin, feedId: nil, after: 0)), .controlSync(requestId: request, origin: origin, feedId: nil, after: 0))
            try throwsCode("malformed") { _ = try relayControlSync(requestId: request, origin: origin, feedId: nil, after: 5) }
            try throwsCode("malformed") { _ = try relayControlSync(requestId: request.uppercased(), origin: origin, feedId: feed, after: 7) }
            let page = ["S1_cover", "S4_revoke", "M1_revoke"].enumerated().map {
                RelayFeedRecord(feedSeq: UInt64($0.offset + 1), recordJson: ctlRecord($0.element))
            }
            func result(_ after: UInt64, _ head: UInt64, _ records: [RelayFeedRecord]) throws -> String {
                try relayControlSyncResult(requestId: request, origin: origin, feedId: feed, after: after, head: head, stationTime: 1_793_620_940_000, records: records)
            }
            let built = try result(0, 3, page)
            guard case let .controlSyncResult(requestId, _, _, after, _, _, records) = try relayDecodeToHost(message: built) else {
                throw Failure(description: "not a page")
            }
            try eq(requestId, request)
            try eq(after, 0)
            try eq(try records.map { try canonicalJson(json: $0.recordJson) }, try page.map { try canonicalJson(json: $0.recordJson) })
            try eq(try relayControlSyncAnswers(call: relayControlSync(requestId: request, origin: origin, feedId: feed, after: 0), result: built), .answers)
            try eq(try relayControlSyncAnswers(call: relayControlSync(requestId: request, origin: origin, feedId: feed, after: 1), result: built), .after)
            var refusedPage = page
            refusedPage[1] = RelayFeedRecord(feedSeq: 2, recordJson: ctlRecord("P4_unknown_field"))
            try throwsCode("unknown_field") { _ = try result(0, 3, refusedPage) }
            try throwsCode("malformed") { _ = try result(0, 2, page) }
            try throwsCode("malformed") { _ = try result(0, 3, [page[1], page[0]]) }
            // Strictly after the echoed after; a head below after holds no record.
            try throwsCode("malformed") { _ = try result(1, 3, page) }
            guard case let .controlSyncResult(_, _, _, _, _, _, emptyPage) = try relayDecodeToHost(message: result(9, 3, [])) else {
                throw Failure(description: "not a page")
            }
            try eq(emptyPage.count, 0)
            try throwsCode("malformed") { _ = try result(9, 3, [page[2]]) }
            let heads = [RelayFeedHead(origin: origin, feedId: feed, head: 3, stationTime: 1_793_620_940_000)]
            let hm = try relayHeads(feeds: heads, membership: mlogHead)
            try eq(try relayDecodeToHost(message: hm), .heads(feeds: heads, membership: mlogHead))
            var withMailbox = o(try JSONSerialization.jsonObject(with: Data(hm.utf8)))
            withMailbox["mailbox"] = ["mailbox_id": feed, "head": 1] as [String: Any]
            try throwsCode("unknown_field") { _ = try relayDecodeToHost(message: js(withMailbox)) }
            try eq(try relayDecodeToStation(message: relayMembershipFetch(after: 2)), .membershipFetch(after: 2))
            let entries = ["E3", "E4", "E5", "E6"].map(entry)
            guard case let .membershipFetchResult(fetchedHead, fetched) = try relayDecodeToHost(message: relayMembershipFetchResult(head: mlogHead, entries: entries)) else {
                throw Failure(description: "not a fetch result")
            }
            try eq(fetchedHead, mlogHead)
            try eq(try fetched.map { try canonicalJson(json: $0) }, try entries.map { try canonicalJson(json: $0) })
            try throwsCode("wrong_message") { _ = try relayDecodeToHost(message: relayControlSync(requestId: request, origin: origin, feedId: nil, after: 0)) }
            try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: "{\"type\":\"relay\",\"op\":\"push_hint\",\"hints\":[]}") }
            try throwsCode("not_strict") { _ = try relayDecodeToStation(message: "{") }
        }
        // designs/protocol/fixtures/r9-vectors-host-route.json's `removed`
        // section (designs/groups.md §10): a route proof checked as a
        // removed host's.
        check("host route: a removed host's proof names its host, the trust generation of its key and the entry that removed it (groups.md §10)") {
            let route = try load("r9-vectors-host-route")
            var own: [String: String] = [:]
            for e in a(route["entries"]).map(o) { own[s(e["label"])] = js(e["entry"]!) }
            func logOf(_ chain: Any?) throws -> MembershipLog {
                try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l + a(chain).map { own[s($0)]! }, now: now)
            }
            let challenge = o(route["challenge"])
            let nonce = unhex(s(challenge["nonce_hex"]))
            let room = s(challenge["room"])
            let atemId = s(challenge["atem_id"])
            func run(_ c: [String: Any]) throws -> RemovedHostRoute {
                try verifyRemovedHostRoute(log: logOf(c["chain"]), proofJson: js(o(c["message"])["proof"]!), nonce: nonce, room: room, atemId: atemId)
            }
            let removed = o(route["removed"])
            let valid = a(removed["valid"]).map(o)
            try eq(valid.count, 4, "valid cases")
            for c in valid {
                let e = o(c["expect"])
                try eq(try run(c), RemovedHostRoute(hostId: s(e["host_id"]), hostTrustGen: u(e["host_trust_gen"]), removedAtSeq: u(e["removed_at_seq"])), s(c["label"]))
            }
            let invalid = a(removed["invalid"]).map(o)
            try eq(invalid.count, 16, "invalid cases")
            for c in invalid {
                do {
                    _ = try run(c)
                    throw Failure(description: "\(s(c["label"])): nothing thrown")
                } catch let AtemError.Invalid(code, _) {
                    try eq(code, s(c["code"]), s(c["label"]))
                }
            }
            try throwsCode("malformed") {
                _ = try verifyRemovedHostRoute(log: logOf(valid[0]["chain"]), proofJson: js(o(valid[0]["message"])["proof"]!), nonce: Data(nonce.prefix(31)), room: room, atemId: atemId)
            }
        }
        check("Station calls: the three refusals exactly and read strictly; a stale-association ack refused without disclosure or ledger advance") {
            let refusals: [((RelayRefusalCode) throws -> String, String, RelayToHost)] = [
                ({ try relayControlSyncRefused(code: $0) }, "control_sync_refused", .controlSyncRefused(code: .forbidden)),
                ({ try relayMembershipFetchRefused(code: $0) }, "membership_fetch_refused", .membershipFetchRefused(code: .forbidden)),
                ({ try relayControlAckRefused(code: $0) }, "control_ack_refused", .controlAckRefused(code: .forbidden)),
            ]
            for (build, op, want) in refusals {
                let msg = try build(.forbidden)
                try eq(try canonicalJson(json: msg), try canonicalJson(json: js(["type": "relay", "op": op, "code": "forbidden"])), op)
                try eq(try relayDecodeToHost(message: msg), want, op)
                try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: msg) }
                let bad: [(String, String)] = [
                    ("\"code\":\"not_found\"", "malformed"),
                    ("\"code\":null", "malformed"),
                    ("\"code\":\"forbidden\",\"feed_id\":\"x\"", "unknown_field"),
                    ("\"code\":\"forbidden\",\"code\":\"forbidden\"", "not_strict"),
                ]
                for (fields, code) in bad {
                    try throwsCode(code) { _ = try relayDecodeToHost(message: "{\"type\":\"relay\",\"op\":\"\(op)\",\(fields)}") }
                }
            }
            // A stale association: the link was verified at trust generation 2, the ack claims 1.
            let f = try load("r9-control-ack-deadline")
            let setup = o(f["setup"])
            let st = o(setup["station"])
            let nowMs: UInt64 = 1_793_620_940_000
            let l = try AckLedgerHandle(origin: s(st["origin"]), accountId: s(st["account_id"]), genesisHash: s(st["genesis_hash"]))
                .record(recordJson: ctlRecord("S4_revoke"), revokedAtMs: 1_793_620_903_000, coveredHosts: ["host-b"], nowMs: nowMs).next
            let before = l.toJson()
            let ack = js(o(a(f["steps"])[1])["control_ack"]!)
            var link = linkOf(o(setup["links"])["host-b"])
            link.hostTrustGen = 2
            try throwsCode("not_the_link") { _ = try l.ack(link: link, ackJson: ack, nowMs: nowMs) }
            try eq(l.toJson(), before)
            try eq(l.pendingReports(), [ReportIntentInfo]())
            let reply = try relayControlAckRefused(code: .forbidden)
            let secrets = [s(st["account_id"]), s(st["genesis_hash"]), s(st["origin"]), "host-b",
                           s(o(o(ctlByLabel["S4_revoke"]!["record"])["body"])["record_id"])]
            for secret in secrets where reply.contains(secret) {
                throw Failure(description: "the refusal names \(secret)")
            }
            link.hostTrustGen = 1
            try eq(try l.ack(link: link, ackJson: ack, nowMs: nowMs).made.count, 2)
        }
        // r9-vectors-station-calls (host-work-v1 §11.4): every message of the six
        // Station calls and the three refusals as the builders write it, byte for
        // byte from its fields (an ack is written again from what it decoded to),
        // read back to those fields (each page record judged by
        // parseControlRecord as the file says), refused by the other side's
        // reader, and every invalid text refused with its code. A page record the
        // control parser refuses can't be built: a Station serves only what it
        // validated at intake.
        let stationCalls = try load("r9-vectors-station-calls")
        check("Station calls: the byte goldens build exactly, read back to their fields and are refused by the other side; every invalid variant is refused with its code") {
            func logHead(_ h: Any?) -> LogHead { LogHead(seq: u(o(h)["seq"]), hash: s(o(h)["hash"])) }
            func judge(_ recordJson: String) throws -> [String: Any] {
                do {
                    return ["parses": true, "record_id": try parseControlRecord(recordJson: recordJson).recordId]
                } catch let e as AtemError {
                    return ["parses": false, "error": codeOf(e).0]
                }
            }
            try eq(u(stationCalls["max_message_bytes"]), 262144)
            try eq(a(stationCalls["calls"]).count >= 20, true, "goldens")
            // The shared vocabulary of reasons (O5), exported: a reason
            // outside it is a later version's, unrecognized.
            let vocabulary = controlWhyCodes()
            try eq(vocabulary, a(stationCalls["why_codes"]).map(s), "the vocabulary of reasons")
            func reasonsOf(_ name: String) -> [String] {
                let golden = a(stationCalls["calls"]).map(o).first { s($0["name"]) == name }!
                let results = a(o(golden["fields"])["results"]).map(o)
                return results.flatMap { a($0["effects"]).map(o) }.compactMap { $0["why"] as? String }
            }
            try eq(reasonsOf("control_ack_with_reasons").allSatisfy { vocabulary.contains($0) }, true, "known reasons")
            try eq(reasonsOf("control_ack_with_unrecognized_reasons").filter { !vocabulary.contains($0) }.count, 2, "unrecognized reasons")
            for c in a(stationCalls["calls"]).map(o) {
                let f = o(c["fields"])
                let wire = s(c["wire"])
                let name = s(c["name"])
                let op = s(c["op"])
                switch op {
                case "control_sync":
                    let feed = f["feed_id"] as? String
                    try eq(try relayControlSync(requestId: s(f["request_id"]), origin: s(f["origin"]), feedId: feed, after: u(f["after"])), wire, name)
                    try throwsCode("wrong_message") { _ = try relayDecodeToHost(message: wire) }
                    try eq(try relayDecodeToStation(message: wire), .controlSync(requestId: s(f["request_id"]), origin: s(f["origin"]), feedId: feed, after: u(f["after"])), name)
                case "control_sync_result":
                    let items = a(f["records"]).map(o)
                    let records = items.map { RelayFeedRecord(feedSeq: u($0["feed_seq"]), recordJson: js($0["record"]!)) }
                    let judged = a(c["judged"]).map(o)
                    let build = {
                        try relayControlSyncResult(requestId: s(f["request_id"]), origin: s(f["origin"]), feedId: s(f["feed_id"]), after: u(f["after"]),
                                                   head: u(f["head"]), stationTime: u(f["station_time"]), records: records)
                    }
                    let handAssembled = (c["hand_assembled"] as? Bool) ?? false
                    try eq(judged.contains(where: { ($0["parses"] as! Bool) == false }), handAssembled, "\(name) hand_assembled")
                    if let refused = judged.first(where: { ($0["parses"] as! Bool) == false }) {
                        try throwsCode(s(refused["error"])) { _ = try build() }
                    } else {
                        try eq(try build(), wire, name)
                    }
                    try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: wire) }
                    guard case let .controlSyncResult(requestId, origin, feedId, after, pageHead, stationTime, read) = try relayDecodeToHost(message: wire) else {
                        throw Failure(description: "\(name): not a page")
                    }
                    try eq(requestId, s(f["request_id"]), name)
                    try eq(origin, s(f["origin"]), name)
                    try eq(feedId, s(f["feed_id"]), name)
                    try eq(after, u(f["after"]), name)
                    try eq(pageHead, u(f["head"]), name)
                    try eq(stationTime, u(f["station_time"]), name)
                    try eq(read.count, items.count, "\(name) records")
                    for (i, r) in read.enumerated() {
                        try eq(r.feedSeq, u(items[i]["feed_seq"]), "\(name) feed_seq")
                        let sent = try JSONSerialization.jsonObject(with: Data(r.recordJson.utf8), options: [.fragmentsAllowed])
                        try eq(canon(sent), canon(items[i]["record"]!), "\(name) record \(i)")
                        var want = judged[i]
                        want["feed_seq"] = nil
                        try eq(canon(try judge(r.recordJson)), canon(want), "\(name) record \(i) judged")
                    }
                case "heads":
                    let feeds = a(f["feeds"]).map(o).map {
                        RelayFeedHead(origin: s($0["origin"]), feedId: s($0["feed_id"]), head: u($0["head"]), stationTime: u($0["station_time"]))
                    }
                    try eq(try relayHeads(feeds: feeds, membership: logHead(f["membership"])), wire, name)
                    try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: wire) }
                    try eq(try relayDecodeToHost(message: wire), .heads(feeds: feeds, membership: logHead(f["membership"])), name)
                case "control_ack":
                    try throwsCode("wrong_message") { _ = try relayDecodeToHost(message: wire) }
                    guard case let .controlAck(ack) = try relayDecodeToStation(message: wire) else {
                        throw Failure(description: "\(name): not an ack")
                    }
                    try eq(try relayControlAck(ack: ack), wire, "\(name) written again")
                    // What it decoded to, field by field, against the golden's fields
                    // (a mapping wrong both ways round wouldn't show in the re-encoding).
                    func effectsOf(_ e: [ControlEffectResult]) -> [[String: Any]] {
                        e.map { effect in
                            var m: [String: Any] = ["effect": effectCode(effect.effect), "result": resultCode(effect.result)]
                            if let why = effect.why { m["why"] = why }
                            return m
                        }
                    }
                    let results: [[String: Any]] = ack.results.map { r in
                        ["effects": effectsOf(r.effects), "record_id": r.recordId]
                    }
                    let decoded: [String: Any] = [
                        "account_id": ack.accountId, "cursor": ack.cursor, "feed_id": ack.feedId,
                        "genesis_hash": ack.genesisHash, "host_id": ack.hostId,
                        "host_trust_gen": ack.hostTrustGen, "origin": ack.origin, "results": results,
                    ]
                    try eq(canon(decoded), canon(f), "\(name) decoded")
                case "membership_fetch":
                    try eq(try relayMembershipFetch(after: u(f["after"])), wire, name)
                    try throwsCode("wrong_message") { _ = try relayDecodeToHost(message: wire) }
                    try eq(try relayDecodeToStation(message: wire), .membershipFetch(after: u(f["after"])), name)
                case "membership_fetch_result":
                    let entries = a(f["entries"]).map { js($0) }
                    try eq(try relayMembershipFetchResult(head: logHead(f["head"]), entries: entries), wire, name)
                    try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: wire) }
                    guard case let .membershipFetchResult(fetchedHead, fetched) = try relayDecodeToHost(message: wire) else {
                        throw Failure(description: "\(name): not a fetch result")
                    }
                    try eq(fetchedHead, logHead(f["head"]), name)
                    try eq(try fetched.map { try canonicalJson(json: $0) }, try entries.map { try canonicalJson(json: $0) }, "\(name) entries")
                default:
                    let built: String
                    let want: RelayToHost
                    switch op {
                    case "control_sync_refused":
                        built = try relayControlSyncRefused(code: .forbidden)
                        want = .controlSyncRefused(code: .forbidden)
                    case "membership_fetch_refused":
                        built = try relayMembershipFetchRefused(code: .forbidden)
                        want = .membershipFetchRefused(code: .forbidden)
                    default:
                        built = try relayControlAckRefused(code: .forbidden)
                        want = .controlAckRefused(code: .forbidden)
                    }
                    try eq(built, wire, name)
                    try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: wire) }
                    try eq(try relayDecodeToHost(message: wire), want, name)
                }
            }
            func textOf(_ c: [String: Any]) -> String {
                if let fill = c["wire_fill"] {
                    let w = o(fill)
                    return s(w["prefix"]) + String(repeating: s(w["fill"]), count: Int(u(w["count"]))) + s(w["suffix"])
                }
                return s(c["wire"])
            }
            // Exactly the bound is read, the same bound for every call that can carry
            // a large page; `accepts` is what it gives back.
            for c in a(stationCalls["at_the_bound"]).map(o) {
                let wire = textOf(c)
                let accepts = o(c["accepts"])
                let name = s(c["name"])
                try eq(wire.utf8.count, 262144, "\(name) bytes")
                switch try relayDecodeToHost(message: wire) {
                case let .controlSyncResult(_, _, _, _, pageHead, _, records):
                    try eq(pageHead, u(accepts["head"]), "\(name) head")
                    try eq(records.count, Int(u(accepts["records"])), "\(name) records")
                    for (r, want) in zip(records, a(accepts["records_parse"])) {
                        try eq(try judge(r.recordJson)["parses"] as! Bool, want as! Bool, "\(name) parse")
                    }
                case let .membershipFetchResult(fetchedHead, fetched):
                    try eq(fetchedHead, logHead(accepts["head"]), "\(name) head")
                    try eq(fetched.count, Int(u(accepts["entries"])), "\(name) entries")
                default:
                    throw Failure(description: "\(name): not a page or a fetch result")
                }
                try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: wire) }
            }
            for bad in a(stationCalls["invalid"]).map(o) {
                let wire = textOf(bad)
                let code = s(bad["code"])
                if s(bad["reader"]) == "to_host" {
                    try throwsCode(code) { _ = try relayDecodeToHost(message: wire) }
                } else {
                    try throwsCode(code) { _ = try relayDecodeToStation(message: wire) }
                }
            }
        }
        check("Station calls: correlation, each matching case's verdict through relayControlSyncAnswers") {
            func verdict(_ v: RelaySyncVerdict) -> String {
                switch v {
                case .answers: return "answers"
                case .requestId: return "request_id"
                case .origin: return "origin"
                case .feedId: return "feed_id"
                case .after: return "after"
                }
            }
            let cases = a(stationCalls["matching"]).map(o)
            try eq(cases.count >= 9, true, "matching cases")
            var seen = Set<String>()
            for c in cases {
                let calls = a(c["calls"]).map(s)
                let verdicts = a(c["verdicts"]).map(s)
                try eq(calls.count, verdicts.count, "\(s(c["name"])) verdicts")
                for (i, call) in calls.enumerated() {
                    let got = verdict(try relayControlSyncAnswers(call: call, result: s(c["result"])))
                    try eq(got, verdicts[i], "\(s(c["name"])) call \(i)")
                    seen.insert(got)
                }
            }
            try eq(seen.sorted(), ["after", "answers", "feed_id", "origin", "request_id"], "every verdict")
            let first = cases[0]
            let firstCall = s(a(first["calls"])[0])
            let firstResult = s(first["result"])
            try throwsCode("wrong_message") { _ = try relayControlSyncAnswers(call: firstResult, result: firstResult) }
            try throwsCode("wrong_message") { _ = try relayControlSyncAnswers(call: firstCall, result: firstCall) }
            try throwsCode("wrong_message") { _ = try relayControlSyncAnswers(call: firstCall, result: relayControlSyncRefused(code: .forbidden)) }
        }
        check("Station: the Portal's statuses in their classes") {
            let want: [(UInt16, String)] = [(200, "confirm"), (401, "retry"), (408, "retry"), (429, "retry"), (500, "retry"), (503, "retry"),
                                            (400, "refuse"), (404, "refuse"), (409, "refuse"), (413, "refuse"), (415, "refuse"),
                                            (204, "refuse"), (302, "refuse"), (403, "stop_reporting")]
            for (status, answer) in want { try eq(answerOf(reportAnswer(status: status)), answer, "\(status)") }
        }

        // ------------------------------- delegated host work: envelopes and results
        // r9-vectors-host-envelope (host-work-v1 §11.5; planned, host role, feature
        // `host`): the device lists (log L and the file's `entries`), the builders
        // reproducing every `built` object byte for byte, and every check's
        // verdict through openEnvelope or acceptResult, with the plaintext an
        // open gives.
        let mail = try load("r9-vectors-host-envelope")
        var mailEntry: [String: [String: Any]] = [:]
        for e in a(mail["entries"]).map(o) { mailEntry[s(e["label"])] = e }
        var mailObject: [String: [String: Any]] = [:]
        for x in a(mail["objects"]).map(o) { mailObject[s(x["label"])] = x }
        let mailChecks = a(mail["checks"]).map(o)
        let mailNow = u(mail["now"])
        func mailList(_ chain: [String]) throws -> MembershipLog {
            let log = try logL()
            try eq(try log.extend(entries: chain.map { js(mailEntry[$0]!["entry"]!) }, now: now).stop, nil, "chain \(chain)")
            return log
        }
        // Every host key under its r9-vectors-keys name, and every host encryption key.
        func mailStore() throws -> AppKeyProvider {
            let store = SoftwareKeyStore()
            for (name, value) in keys {
                guard let parts = value as? [String: Any] else { continue }
                if let k = parts["host_key"] { try store.insertEd25519(keyId: name, seed: unhex(s(o(k)["secret_hex"]))) }
                if name.hasPrefix("host-"), let k = parts["enc"] { try store.insertX25519(keyId: name, secret: unhex(s(o(k)["secret_hex"]))) }
            }
            return store.provider()
        }
        func encKey(_ name: String) -> PublicKeyData { PublicKeyData(alg: .x25519, raw: unhex(s(key(name, "enc")["pub_hex"]))) }
        func mailHost(_ h: Any?) -> MailHostData { MailHostData(hostId: s(o(h)["host_id"]), hostTrustGen: u(o(h)["host_trust_gen"])) }
        func mailFields(_ body: Any?) -> MailFieldsData {
            let b = o(body)
            let head = o(b["signed_at_head"])
            return MailFieldsData(
                accountId: s(b["account_id"]), genesisHash: s(b["genesis_hash"]), sender: mailHost(b["sender"]), recipient: mailHost(b["recipient"]),
                encKid: s(o(b["recipient"])["enc_kid"]), id: s(b["id"]), createdAt: u(b["created_at"]), expiresAt: u(b["expires_at"]),
                signedAtHead: LogHead(seq: u(head["seq"]), hash: s(head["hash"])),
                // An envelope's item; a result has none.
                item: b["kind"].map { MailItemData(kind: s($0) == "task" ? .task : .message, groupId: s(b["group_id"])) })
        }
        // The keys it accepts, and every key it made (`generated`), by their key ids.
        func mailRecipient(_ r: Any?) throws -> MailRecipientData {
            let x = o(r)
            let keyRefs = try a(x["keys"]).map { MailKeyData(keyId: s($0), encKid: try encKid(encKey: encKey(s($0)))) }
            let generated = try a(x["generated"]).map { try encKid(encKey: encKey(s($0))) }
            return MailRecipientData(hostId: s(x["host_id"]), hostTrustGen: u(x["host_trust_gen"]), keys: keyRefs, generated: generated)
        }
        func mailOutbox(_ v: Any?) -> MailOutboxData {
            let x = o(v)
            return MailOutboxData(recipient: mailHost(x["recipient"]), itemId: s(x["item_id"]))
        }
        func sha256Hex(_ text: String) -> String { SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined() }
        // A verdict as `expect` writes it; an open's plaintext against the object's.
        func mailExpect(_ c: [String: Any], _ verdict: [String: Any], _ plain: String?) throws {
            let label = s(c["label"])
            try eq(canon(verdict), canon(o(c["expect"])), label)
            guard let plain = plain else { return }
            let sealed = o(mailObject[s(c["object"])]!["sealed"])
            if let text = sealed["plaintext"] {
                try eq(plain, s(text), label)
            } else {
                try eq(UInt64(Data(plain.utf8).count), u(sealed["plaintext_bytes"]), label)
                try eq(sha256Hex(plain), s(sealed["plaintext_sha256"]), label)
            }
        }
        func mailSender(_ h: MailHostData) -> [String: Any] { ["host_id": h.hostId, "host_trust_gen": h.hostTrustGen] }
        func envelopeVerdict(_ got: EnvelopeVerdictInfo) -> ([String: Any], String?) {
            switch got {
            case let .open(plainJson, sender): return (["verdict": "open", "sender": sender], plainJson)
            case let .pending(hostId, hostTrustGen): return (["verdict": "pending", "host_id": hostId, "host_trust_gen": hostTrustGen], nil)
            case let .refused(reason, evidence): return (["verdict": "refused", "reason": reason, "evidence": evidence], nil)
            case let .refusedAuthenticated(objectId, reason, sender):
                return (["verdict": "refused_authenticated", "object_id": objectId, "reason": reason, "sender": mailSender(sender)], nil)
            case let .unavailable(code, detail): return (["verdict": "unavailable", "code": code, "detail": detail], nil)
            }
        }
        func resultVerdict(_ got: ResultVerdictInfo) -> ([String: Any], String?) {
            switch got {
            case let .accepted(plainJson, sender): return (["verdict": "accepted", "sender": sender], plainJson)
            case let .notDelivered(plainJson, sender, reason): return (["verdict": "not_delivered", "sender": sender, "reason": reason], plainJson)
            case let .pending(hostId, hostTrustGen): return (["verdict": "pending", "host_id": hostId, "host_trust_gen": hostTrustGen], nil)
            case let .refused(reason, evidence): return (["verdict": "refused", "reason": reason, "evidence": evidence], nil)
            case let .refusedAuthenticated(objectId, reason, sender):
                return (["verdict": "refused_authenticated", "object_id": objectId, "reason": reason, "sender": mailSender(sender)], nil)
            case let .unavailable(code, detail): return (["verdict": "unavailable", "code": code, "detail": detail], nil)
            }
        }
        check("host mail: the entries extend log L to their hashes") {
            for e in a(mail["entries"]).map(o) {
                let r = try mailList(a(e["chain"]).map(s)).extend(entries: [js(e["entry"]!)], now: now)
                try eq(r.stop, nil, s(e["label"]))
                try eq(r.head.hash, s(e["entry_hash"]), s(e["label"]))
            }
        }
        check("host mail: the builders reproduce every built object; a fresh seal opens; what no builder seals is refused") {
            let store = try mailStore()
            var built = 0
            for x in a(mail["objects"]).map(o) where (x["built"] as? Bool) == true {
                let sealed = o(x["sealed"])
                guard let plain = sealed["plaintext"] as? String else { continue }
                let fields = mailFields(o(x["object"])["body"])
                let signer = s(x["signed_with"])
                let to = encKey(s(sealed["to"]))
                let ikmE = unhex(s(sealed["ikmE_hex"]))
                let made: String
                if s(x["kind"]) == "envelope" {
                    made = try sealEnvelopeWithIkm(provider: store, hostKeyId: signer, fields: fields, plainJson: plain, recipientEnc: to, ikmE: ikmE)
                } else {
                    made = try sealResultWithIkm(provider: store, hostKeyId: signer, fields: fields, plainJson: plain, recipientEnc: to, ikmE: ikmE)
                }
                try eq(made, try canonicalJson(json: js(x["object"]!)), s(x["label"]))
                built += 1
            }
            if built < 20 { throw Failure(description: "\(built) built") }
            let b = ["M7_add_host_b", "M8_enc_a", "M9_enc_b", "M10_add_host_evil", "M11_group"]
            let toB = MailRecipientData(
                hostId: "host-b", hostTrustGen: 1, keys: [MailKeyData(keyId: "host-b-enc-1", encKid: try encKid(encKey: encKey("host-b-enc-1")))],
                generated: [try encKid(encKey: encKey("host-b-enc-1"))])
            let req = mailObject["request"]!
            let reqPlain = s(o(req["sealed"])["plaintext"])
            let fresh = try sealEnvelope(provider: store, hostKeyId: "host-a", fields: mailFields(o(req["object"])["body"]), plainJson: reqPlain, recipientEnc: encKey("host-b-enc-1"))
            try eq(try openEnvelope(objectJson: fresh, log: try mailList(b), me: toB, provider: store, nowMs: mailNow), .open(plainJson: reqPlain, sender: "host:host-a"))
            // The builder seals a plaintext's canonical form only.
            let loose = mailObject["plaintext_not_canonical"]!
            let loosePlain = s(o(loose["sealed"])["plaintext"])
            let canonicalSeal = try sealEnvelope(provider: store, hostKeyId: "host-a", fields: mailFields(o(loose["object"])["body"]), plainJson: loosePlain, recipientEnc: encKey("host-b-enc-1"))
            guard case let .open(openedJson, _) = try openEnvelope(objectJson: canonicalSeal, log: try mailList(b), me: toB, provider: store, nowMs: mailNow) else {
                throw Failure(description: "the canonical seal doesn't open")
            }
            try eq(openedJson, try canonicalJson(json: loosePlain))
            let receipt = mailObject["delivered"]!
            let freshResult = try sealResult(provider: store, hostKeyId: "host-b", fields: mailFields(o(receipt["object"])["body"]), plainJson: s(o(receipt["sealed"])["plaintext"]), recipientEnc: encKey("host-a-enc-1"))
            let toA = MailRecipientData(
                hostId: "host-a", hostTrustGen: 1, keys: [MailKeyData(keyId: "host-a-enc-1", encKid: try encKid(encKey: encKey("host-a-enc-1")))],
                generated: [try encKid(encKey: encKey("host-a-enc-1"))])
            let row = mailOutbox(mailChecks.first { s($0["label"]) == "delivered_accepted" }!["outbox"])
            guard case .accepted(_, _) = try acceptResult(objectJson: freshResult, log: try mailList(b), me: toA, outbox: row, provider: store, nowMs: mailNow) else {
                throw Failure(description: "a fresh result isn't accepted")
            }
            let nul = mailObject["plaintext_null"]!
            try throwsCode("null_value") { _ = try sealEnvelope(provider: store, hostKeyId: "host-a", fields: mailFields(o(nul["object"])["body"]), plainJson: s(o(nul["sealed"])["plaintext"]), recipientEnc: encKey("host-b-enc-1")) }
            let dropped = mailObject["receipt_dropped_answer"]!
            try throwsCode("malformed") { _ = try sealResult(provider: store, hostKeyId: "host-b", fields: mailFields(o(dropped["object"])["body"]), plainJson: s(o(dropped["sealed"])["plaintext"]), recipientEnc: encKey("host-a-enc-1")) }
            // The enc_kid names the key sealed to.
            try throwsCode("malformed") { _ = try sealEnvelope(provider: store, hostKeyId: "host-a", fields: mailFields(o(req["object"])["body"]), plainJson: reqPlain, recipientEnc: encKey("host-a-enc-1")) }
        }
        check("host mail: every envelope check's verdict (openEnvelope)") {
            let store = try mailStore()
            var n = 0
            for c in mailChecks where s(c["call"]) == "open_envelope" {
                let object = js(mailObject[s(c["object"])]!["object"]!)
                let got = try openEnvelope(objectJson: object, log: try mailList(a(c["chain"]).map(s)), me: try mailRecipient(c["receiver"]), provider: store, nowMs: u(c["now"]))
                let (verdict, plain) = envelopeVerdict(got)
                try mailExpect(c, verdict, plain)
                n += 1
            }
            if n < 60 { throw Failure(description: "\(n) checks") }
            #if canImport(CryptoKit)
            // Through a platform provider (CryptoKit, as Astation's): the
            // request opens, and the re-signed copy's seal doesn't
            // (ProviderError.OpenFailed), so it is refused authenticated,
            // open_failed, as through the software store.
            let platform = CryptoKitKeys()
            try platform.addX25519("host-b-enc-1", secret: unhex(s(key("host-b-enc-1", "enc")["secret_hex"])))
            for label in ["request_opens", "resigned"] {
                let c = mailChecks.first { s($0["label"]) == label }!
                let object = js(mailObject[s(c["object"])]!["object"]!)
                let got = try openEnvelope(objectJson: object, log: try mailList(a(c["chain"]).map(s)), me: try mailRecipient(c["receiver"]), provider: platform, nowMs: u(c["now"]))
                let (verdict, plain) = envelopeVerdict(got)
                try mailExpect(c, verdict, plain)
            }
            // A low-order `enc` (the zero point) doesn't open either: the
            // encapsulated key's refusal is OpenFailed too.
            do {
                _ = try platform.hpkeOpen(keyId: "host-b-enc-1", enc: Data(count: 32), ct: Data(count: 16), info: Data(), aad: Data())
                throw Failure(description: "a low-order enc opened")
            } catch ProviderError.OpenFailed {
            }
            #endif
        }
        check("host mail: every result check's verdict (acceptResult)") {
            let store = try mailStore()
            var n = 0
            for c in mailChecks where s(c["call"]) == "accept_result" {
                let object = js(mailObject[s(c["object"])]!["object"]!)
                let got = try acceptResult(objectJson: object, log: try mailList(a(c["chain"]).map(s)), me: try mailRecipient(c["receiver"]), outbox: mailOutbox(c["outbox"]), provider: store, nowMs: u(c["now"]))
                let (verdict, plain) = resultVerdict(got)
                try mailExpect(c, verdict, plain)
                n += 1
            }
            if n < 20 { throw Failure(description: "\(n) checks") }
        }

        // ------------------------------------------------- a phone's native mail
        // r9-vectors-native-envelope (designs/offline-tasks.md §1, §7.3): the
        // entries extend log L, sealNativeEnvelopeWithIkm reproduces every
        // built object (a task's pad included), every check's verdict through
        // openNativeEnvelope (host role) or a host's reader, the standings and
        // recipients, and the phone's builders (CryptoKit, as Astation's):
        // the recipient, pin and head from its own list, the id minted, a task
        // over 4 KiB, signed under NativeMail (routine), opened by the host as
        // composed; what no host takes refused before signing.
        let nat = try load("r9-vectors-native-envelope")
        var natEntry: [String: [String: Any]] = [:]
        for e in a(nat["entries"]).map(o) { natEntry[s(e["label"])] = e }
        var natObject: [String: [String: Any]] = [:]
        for x in a(nat["objects"]).map(o) { natObject[s(x["label"])] = x }
        let natNow = u(nat["now"])
        let natClock = HostClock(wallMs: natNow, monoMs: 1000, bootId: "boot-1")
        let natWait: UInt64 = 24 * 3600 * 1000 + 1
        let natB = ["N7_add_host_b", "N8_enc_b", "N9_add_desk"]
        func natList(_ chain: [String], _ waitEnded: Bool = false) throws -> MembershipLog {
            let log = try MembershipLog.verify(accountId: account, genesisHash: genesis, entries: l, now: natClock)
            try eq(try log.extend(entries: chain.map { js(natEntry[$0]!["entry"]!) }, now: natClock).stop, nil, "chain \(chain)")
            if waitEnded { _ = try log.advance(now: HostClock(wallMs: natNow + natWait, monoMs: 1000 + natWait, bootId: "boot-1")) }
            return log
        }
        // Every device key under <name>/auth, every host key and host
        // encryption key under its name.
        func natStore() throws -> AppKeyProvider {
            let store = SoftwareKeyStore()
            for (name, value) in keys {
                guard let parts = value as? [String: Any] else { continue }
                if let k = parts["host_key"] { try store.insertEd25519(keyId: name, seed: unhex(s(o(k)["secret_hex"]))) }
                if name.hasPrefix("host-"), let k = parts["enc"] { try store.insertX25519(keyId: name, secret: unhex(s(o(k)["secret_hex"]))) }
                if let k = parts["auth"] {
                    let auth = o(k)
                    if (auth["alg"] as? String) == "p256" { try store.insertP256(keyId: "\(name)/auth", secret: unhex(s(auth["secret_hex"]))) }
                    if (auth["alg"] as? String) == "ed25519" { try store.insertEd25519(keyId: "\(name)/auth", seed: unhex(s(auth["secret_hex"]))) }
                }
            }
            return store.provider()
        }
        // What a receiver reads: a task's pad dropped.
        func unpadded(_ text: String) throws -> String {
            var v = o(try JSONSerialization.jsonObject(with: utf8(text)))
            if s(v["kind"]) == "task" { v.removeValue(forKey: "pad") }
            return try canonicalJson(json: js(v))
        }
        func natVerdict(_ got: NativeVerdictInfo) -> ([String: Any], String?) {
            switch got {
            case let .open(plainJson, sender): return (["verdict": "open", "sender": sender], plainJson)
            case let .pending(deviceId): return (["verdict": "pending", "device_id": deviceId], nil)
            case let .refused(reason, evidence): return (["verdict": "refused", "reason": reason, "evidence": evidence], nil)
            case let .refusedAuthenticated(objectId, reason, deviceId, closed):
                var v: [String: Any] = ["verdict": "refused_authenticated", "object_id": objectId, "reason": reason, "device_id": deviceId]
                if let c = closed { v["closed"] = ["task_id": c.taskId, "workflow_id": c.workflowId, "expires_at": c.expiresAt] }
                return (v, nil)
            case let .unavailable(code, detail): return (["verdict": "unavailable", "code": code, "detail": detail], nil)
            }
        }
        func natMail(_ label: String) -> NativeMailData {
            let b = o(o(natObject[label]!["object"])["body"])
            return NativeMailData(deviceId: s(o(b["sender"])["device_id"]), hostId: s(o(b["recipient"])["host_id"]), createdAt: u(b["created_at"]), expiresAt: u(b["expires_at"]))
        }
        func natStop(_ text: String) throws -> NativeStopData {
            let v = o(try JSONSerialization.jsonObject(with: utf8(text)))
            let taskId = s(v["task_id"])
            switch s(v["kind"]) {
            case "cancel": return .cancel(taskId: taskId)
            default: return .interrupt(taskId: taskId, rollbackTaskId: (v["rollback"] as? [String: Any]).map { s($0["task_id"]) })
            }
        }
        func natSealed(_ label: String) -> String { s(o(natObject[label]!["sealed"])["plaintext"]) }
        func toHostB() throws -> MailRecipientData {
            try mailRecipient(["host_id": "host-b", "host_trust_gen": 1, "keys": ["host-b-enc-1"], "generated": ["host-b-enc-1"]])
        }
        check("native mail: the entries extend log L to their hashes") {
            for e in a(nat["entries"]).map(o) {
                let r = try natList(a(e["chain"]).map(s)).extend(entries: [js(e["entry"]!)], now: natClock)
                try eq(r.stop, nil, s(e["label"]))
                try eq(r.head.hash, s(e["entry_hash"]), s(e["label"]))
            }
        }
        check("native mail: the builder reproduces every built object (a task's pad included)") {
            let store = try natStore()
            var built = 0
            for x in a(nat["objects"]).map(o) where s(x["kind"]) == "native" && (x["built"] as? Bool) == true {
                let sealed = o(x["sealed"])
                guard let plain = sealed["plaintext"] as? String else { continue }
                let b = o(o(x["object"])["body"])
                let head = o(b["signed_at_head"])
                let fields = NativeFieldsData(
                    accountId: s(b["account_id"]), genesisHash: s(b["genesis_hash"]), deviceId: s(o(b["sender"])["device_id"]),
                    recipient: mailHost(b["recipient"]), encKid: s(o(b["recipient"])["enc_kid"]), id: s(b["id"]),
                    createdAt: u(b["created_at"]), expiresAt: u(b["expires_at"]), signedAtHead: LogHead(seq: u(head["seq"]), hash: s(head["hash"])))
                let made = try sealNativeEnvelopeWithIkm(provider: store, authKeyId: s(x["signed_with"]), fields: fields, plainJson: plain, recipientEnc: encKey(s(sealed["to"])), ikmE: unhex(s(sealed["ikmE_hex"])))
                try eq(made, try canonicalJson(json: js(x["object"]!)), s(x["label"]))
                built += 1
            }
            if built < 10 { throw Failure(description: "\(built) built") }
        }
        check("native mail: every check's verdict (openNativeEnvelope; a host's reader, openEnvelope)") {
            let store = try natStore()
            var n = 0
            for c in a(nat["checks"]).map(o) {
                let label = s(c["label"])
                let x = natObject[s(c["object"])]!
                let object = js(x["object"]!)
                let log = try natList(a(c["chain"]).map(s), (c["wait_ended"] as? Bool) == true)
                if s(c["call"]) == "open_native_envelope" {
                    let (verdict, plain) = natVerdict(try openNativeEnvelope(objectJson: object, log: log, me: try mailRecipient(c["receiver"]), provider: store, nowMs: u(c["now"])))
                    try eq(canon(verdict), canon(o(c["expect"])), label)
                    if let plain = plain {
                        let sealed = o(x["sealed"])
                        if let text = sealed["plaintext"] {
                            try eq(plain, try unpadded(s(text)), label)
                        } else {
                            try eq(UInt64(Data(plain.utf8).count), u(sealed["plaintext_bytes"]), label)
                            try eq(sha256Hex(plain), s(sealed["plaintext_sha256"]), label)
                        }
                    }
                } else {
                    let (verdict, _) = envelopeVerdict(try openEnvelope(objectJson: object, log: log, me: try mailRecipient(c["receiver"]), provider: store, nowMs: u(c["now"])))
                    try eq(canon(verdict), canon(o(c["expect"])), label)
                }
                n += 1
            }
            if n < 70 { throw Failure(description: "\(n) checks") }
        }
        check("native mail: standings and recipients (nativeMailStanding, nativeMailRecipient)") {
            for c in a(nat["standings"]).map(o) {
                let got = nativeMailStanding(log: try natList(a(c["chain"]).map(s), (c["wait_ended"] as? Bool) == true), deviceId: s(c["device_id"]), signedSeq: u(c["signed_seq"]))
                try eq(got ?? "holds", s(c["expect"]), s(c["label"]))
            }
            for c in a(nat["recipients"]).map(o) {
                let want = o(c["expect"])
                switch nativeMailRecipient(log: try natList(a(c["chain"]).map(s)), hostId: s(c["host_id"])) {
                case let .recipient(host, encKidGot):
                    let keyName = s(want["key"])
                    try eq(encKidGot, try encKid(encKey: encKey(keyName)), s(c["label"]))
                    try eq(canon(["host_id": host.hostId, "host_trust_gen": host.hostTrustGen, "enc_kid": encKidGot, "key": keyName] as [String: Any]), canon(want), s(c["label"]))
                case let .noRecipient(reason):
                    try eq(canon(["reason": reason]), canon(want), s(c["label"]))
                }
            }
        }
        #if canImport(CryptoKit)
        check("native mail: the phone's builders seal what the host opens; what no host takes is refused") {
            let host = try natStore()
            let phone = CryptoKitKeys()
            try phone.addP256("dev-phone/auth", secret: unhex(s(key("dev-phone", "auth")["secret_hex"])))
            try phone.addEd25519("dev-desk/auth", seed: unhex(s(key("dev-desk", "auth")["secret_hex"])))
            func opened(_ x: NativeMailObject) throws -> NativeVerdictInfo {
                try openNativeEnvelope(objectJson: x.objectJson, log: try natList(natB), me: try toHostB(), provider: host, nowMs: natNow)
            }
            func sameBody(_ x: NativeMailObject, _ label: String) throws {
                var got = o(o(try JSONSerialization.jsonObject(with: utf8(x.objectJson)))["body"])
                var want = o(o(natObject[label]!["object"])["body"])
                try eq(s(got["id"]), x.id, label)
                if s(got["id"]) == s(want["id"]) { throw Failure(description: "\(label): the id is minted") }
                for k in ["id", "sealed_hash"] { got.removeValue(forKey: k); want.removeValue(forKey: k) }
                try eq(canon(got), canon(want), label)
            }
            let t = o(try JSONSerialization.jsonObject(with: utf8(natSealed("task"))))
            let task = try nativeMailSealTask(provider: phone, authKeyId: "dev-phone/auth", log: try natList(natB), mail: natMail("task"), taskJson: js(t["task"]!))
            try sameBody(task, "task")
            if Data(task.objectJson.utf8).count <= 4096 { throw Failure(description: "a task over 4 KiB") }
            try eq(try opened(task), .open(plainJson: try unpadded(natSealed("task")), sender: "member:dev-phone"))
            for label in ["cancel", "interrupt", "interrupt_rollback"] {
                let text = natSealed(label)
                let stop = try nativeMailSealStop(provider: phone, authKeyId: "dev-phone/auth", log: try natList(natB), mail: natMail(label), stop: try natStop(text))
                try sameBody(stop, label)
                if Data(stop.objectJson.utf8).count > 4096 { throw Failure(description: "\(label): a stop at most 4 KiB") }
                try eq(try opened(stop), .open(plainJson: text, sender: "member:dev-phone"), label)
            }
            let d = o(try JSONSerialization.jsonObject(with: utf8(natSealed("task_desk"))))
            let desk = try nativeMailSealTask(provider: phone, authKeyId: "dev-desk/auth", log: try natList(natB), mail: natMail("task_desk"), taskJson: js(d["task"]!))
            guard case let .open(_, sender) = try opened(desk) else { throw Failure(description: "dev-desk's task doesn't open") }
            try eq(sender, "member:dev-desk")
            // Every signature a routine NativeMail one, its body shown.
            try eq(phone.requests.count, 5)
            for r in phone.requests {
                try eq(r.purpose, .nativeMail)
                try eq(r.freshConfirmation, false)
                try eq(r.label, "atem-native-envelope-v1")
                try eq(s(o(try JSONSerialization.jsonObject(with: utf8(r.bodyJson!)))["type"]), "atem-native-envelope")
            }
            // Refused before anything is signed, naming why.
            let cancel = try natStop(natSealed("cancel"))
            let m0 = natMail("cancel")
            func refused(_ mail: NativeMailData, _ key: String, _ why: String) throws {
                do {
                    _ = try nativeMailSealStop(provider: host, authKeyId: key, log: try natList(natB), mail: mail, stop: cancel)
                } catch let e as AtemError {
                    let (code, detail) = codeOf(e)
                    try eq(code, "malformed", why)
                    if !(detail ?? "").hasSuffix(why) { throw Failure(description: "\(why): \(detail ?? "")") }
                    return
                }
                throw Failure(description: "\(why): sealed")
            }
            try refused(NativeMailData(deviceId: m0.deviceId, hostId: "host-z", createdAt: m0.createdAt, expiresAt: m0.expiresAt), "dev-phone/auth", "unknown_host")
            try refused(NativeMailData(deviceId: m0.deviceId, hostId: "host-a", createdAt: m0.createdAt, expiresAt: m0.expiresAt), "dev-phone/auth", "no_host_enc_key")
            try refused(NativeMailData(deviceId: "dev-ipad", hostId: m0.hostId, createdAt: m0.createdAt, expiresAt: m0.expiresAt), "dev-ipad/auth", "removed_sender")
            try refused(NativeMailData(deviceId: "svc-discord", hostId: m0.hostId, createdAt: m0.createdAt, expiresAt: m0.expiresAt), "svc-discord/auth", "not_a_native")
            try refused(m0, "dev-desk/auth", "auth_key_mismatch")
            try refused(NativeMailData(deviceId: m0.deviceId, hostId: m0.hostId, createdAt: m0.createdAt, expiresAt: m0.createdAt), "dev-phone/auth", "times")
            guard case let .cancel(taskId) = cancel else { throw Failure(description: "a cancel") }
            try throwsCode("malformed") { _ = try nativeMailSealStop(provider: host, authKeyId: "dev-phone/auth", log: try natList(natB), mail: m0, stop: .interrupt(taskId: taskId, rollbackTaskId: taskId)) }
        }
        #endif

        // r9-vectors-mailbox-calls' natives' parts: heads with the native
        // mailbox, natives' objects' hash, every native's put of the scenarios
        // read as one and answered, and a phone's put frame. Its put_checks are
        // the Station's native_put_check, in the crate it links, not the
        // bindings.
        let mcalls = try load("r9-vectors-mailbox-calls")
        func fill(_ c: [String: Any]) -> String {
            guard let f = c["wire_fill"] as? [String: Any] else { return s(c["wire"]) }
            return s(f["prefix"]) + String(repeating: s(f["fill"]), count: Int(u(f["count"]))) + s(f["suffix"])
        }
        func mboxHead(_ h: Any?) -> RelayMailboxHead? {
            guard let x = h as? [String: Any] else { return nil }
            return RelayMailboxHead(mailboxId: s(x["mailbox_id"]), head: u(x["head"]))
        }
        check("native mailbox: heads with the native mailbox (relayDecodeToHostWith)") {
            let readers: [String: RelayAccept] = [
                "strict": RelayAccept(mailbox: false, nativeMailbox: false), "mailbox": RelayAccept(mailbox: true, nativeMailbox: false),
                "native_mail": RelayAccept(mailbox: false, nativeMailbox: true), "both": RelayAccept(mailbox: true, nativeMailbox: true),
            ]
            var natives = 0
            for c in a(mcalls["heads"]).map(o) {
                let accept = readers[s(c["reader"])]!
                if let code = c["code"] as? String {
                    try throwsCode(code) { _ = try relayDecodeToHostWith(message: fill(c), accept: accept) }
                    continue
                }
                let got = try relayDecodeToHostWith(message: fill(c), accept: accept)
                let accepts = o(c["accepts"])
                try eq(got.mailbox, mboxHead(accepts["mailbox"]), s(c["name"]))
                try eq(got.nativeMailbox, mboxHead(accepts["native_mailbox"]), s(c["name"]))
                if got.nativeMailbox != nil { natives += 1 }
            }
            if natives < 2 { throw Failure(description: "\(natives) native heads") }
            for sc in a(mcalls["scenarios"]).map(o) {
                for e in a(sc["events"]).map(o) where s(e["event"]) == "heads" && (e["native_mail"] as? Bool) == true {
                    let got = try relayDecodeToHostWith(message: s(e["answer"]), accept: RelayAccept(mailbox: (e["host_senders"] as? Bool) == true, nativeMailbox: true))
                    try eq(got.nativeMailbox, mboxHead(o(e["expect"])["native_mailbox"]), s(sc["name"]))
                }
            }
        }
        check("native mailbox: natives' objects and puts (mailboxObjectHash, relayMailboxDecodeToStation, relayMailboxPut)") {
            for x in a(mcalls["native_objects"]).map(o) { try eq(try mailboxObjectHash(objectJson: js(x["object"]!)), s(x["object_hash"]), s(x["label"])) }
            var n = 0
            for sc in a(mcalls["scenarios"]).map(o) {
                for e in a(sc["events"]).map(o) where s(e["event"]) == "native_put" {
                    guard let call = e["call"] as? String else { continue }
                    let read: RelayMailboxToStation
                    do {
                        read = try relayMailboxDecodeToStation(message: call)
                    } catch {
                        try eq(s(o(e["expect"])["outcome"]), "dropped", s(sc["name"]))
                        continue
                    }
                    switch read {
                    case let .nativeMailboxPut(_, objectJson, objectHash, body):
                        let b = o(o(o(try JSONSerialization.jsonObject(with: utf8(call)))["object"])["body"])
                        try eq(objectHash, try mailboxObjectHash(objectJson: objectJson), s(sc["name"]))
                        try eq([body.deviceId, body.id, body.sealedHash], [s(o(b["sender"])["device_id"]), s(b["id"]), s(b["sealed_hash"])], s(sc["name"]))
                        n += 1
                    case .mailboxPut:
                        try eq(s(o(e["expect"])["code"]), "forbidden", s(sc["name"]))
                    default:
                        throw Failure(description: "\(s(sc["name"])): not a put")
                    }
                    if let answer = e["answer"] as? String {
                        try eq(try relayMailboxAnswers(call: call, answer: answer), .answers, s(sc["name"]))
                    }
                }
            }
            if n < 30 { throw Failure(description: "\(n) natives' puts") }
            let first = o(a(mcalls["native_objects"])[0])
            let frame = try relayMailboxPut(requestId: "55aa5bab-e253-4b6c-a83f-c86e6b028aa1", objectJson: js(first["object"]!))
            guard case let .nativeMailboxPut(requestId, _, objectHash, _) = try relayMailboxDecodeToStation(message: frame) else {
                throw Failure(description: "a native's put")
            }
            try eq([requestId, objectHash], ["55aa5bab-e253-4b6c-a83f-c86e6b028aa1", s(first["object_hash"])])
            try throwsCode("malformed") { _ = try relayMailboxPut(requestId: "not-an-id", objectJson: js(first["object"]!)) }
        }

        // ------------------------------------------------------------ recovery
        let kit = o(rec["kit"])
        func kit1() throws -> RecoveryKitHandle {
            try RecoveryKitHandle.read(r: unhex(s(rec["R_hex"])), accountId: s(kit["account_id"]), genesisHash: s(kit["genesis_hash"]), kitTag: unhex(s(kit["kit_tag_hex"])))
        }
        let recoveryPub = b64u(s(o(rec["recovery_key"])["pub"]))
        check("kit 1: tag, recovery key, X25519 key") {
            let k = try kit1()
            try eq(hex(k.kitTag()), s(kit["kit_tag_hex"]))
            try eq(hex(k.recoveryKey().raw), hex(recoveryPub))
            try eq(hex(try k.x25519Public()), s(rec["recovery_key_x25519_pub_hex"]))
            try eq(hex(try ed25519PublicToX25519(key: PublicKeyData(alg: .ed25519, raw: recoveryPub))), s(rec["recovery_key_x25519_pub_hex"]))
            try eq(hashFields(fields: [utf8("atem-r9-test-key"), utf8("recovery kit R")]), s(rec["R_hex"]))
        }
        check("a mistyped kit is refused") {
            var tag = unhex(s(kit["kit_tag_hex"]))
            tag[0] ^= 1
            try throwsCode("kit_tag_mismatch") { _ = try RecoveryKitHandle.read(r: unhex(s(rec["R_hex"])), accountId: s(kit["account_id"]), genesisHash: s(kit["genesis_hash"]), kitTag: tag) }
        }
        check("K backups: hash, open with kit 1, refused by kit 2") {
            let kb = o(rec["k_backup"])
            try eq(try parseKBackup(envelopeJson: js(kb["wire"]!)).backupHash, s(kb["backup_hash"]))
            let out = try openKBackup(envelopeJson: js(kb["wire"]!), kit: kit1())
            let plain = a(o(try JSONSerialization.jsonObject(with: utf8(s(kb["plain_jcs"]))))["keys"]).map(o)
            try eq(out.map { $0.kid }, plain.map { s($0["kid"]) })
            try eq(out.map { hex($0.k) }, plain.map { hex(b64u(s($0["k"]))) })
            let k2 = o(rec["kit_2"])
            let k2kit = o(k2["kit"])
            let kit2 = try RecoveryKitHandle.read(r: unhex(s(k2["R_hex"])), accountId: s(k2kit["account_id"]), genesisHash: s(k2kit["genesis_hash"]), kitTag: unhex(s(k2kit["kit_tag_hex"])))
            try throwsCode("backup_invalid") { _ = try openKBackup(envelopeJson: js(kb["wire"]!), kit: kit2) }
            _ = try openKBackup(envelopeJson: js(o(k2["k_backup_resealed"])["wire"]!), kit: kit2)
            let bad = o(rec["k_backup_bad_ct"])
            try eq(try parseKBackup(envelopeJson: js(bad["wire"]!)).backupHash, s(bad["backup_hash"]))
            try throwsCode("backup_invalid") { _ = try openKBackup(envelopeJson: js(bad["wire"]!), kit: kit1()) }
        }
        check("recovery entry hash") { try eq(try signedObjectInfo(json: js(o(rec["recovery_entry"])["entry"]!)).entryHash, s(rec["recovery_entry_hash"])) }
        func restore() throws -> RestoreSession {
            try RestoreSession.read(r: unhex(s(rec["R_hex"])), accountId: s(kit["account_id"]), genesisHash: s(kit["genesis_hash"]), kitTag: unhex(s(kit["kit_tag_hex"])))
        }
        check("restore: a substitute chain is refused by the kit's anchor") {
            let session = try restore()
            let sub = o(rec["substitute_chain"])
            try throwsCode("genesis_mismatch") {
                _ = try session.attempt(relayEntries: a(sub["entries"]).map { entry(s($0)) }, envelopeJson: js(o(sub["backup"])["wire"]!), hostAccepts: [], now: now)
            }
            try eq(session.kStored(), false)
        }
        check("restore: no host reachable withholds; a host head confirms") {
            let session = try restore()
            let entries = l + [entry("KB7")]
            let wire = js(o(rec["k_backup"])["wire"]!)
            try throwsCode("no_host_reachable") { _ = try session.attempt(relayEntries: entries, envelopeJson: wire, hostAccepts: [], now: now) }
            try eq(session.waitingForHosts(), ["host-a"])
            let r = try session.attempt(relayEntries: entries, envelopeJson: wire, hostAccepts: [HostAcceptPair(initJson: js(hs["init"]!), acceptJson: js(hs["accept"]!))], now: now)
            try eq(r.head.seq, 7)
            try eq(r.keys.map { $0.kid }, ["b982533d", "1f2e3d4c"])
            try eq(session.kStored(), true)
            try eq(session.mayRotateK(deviceId: "dev-newmac"), false)
        }

        // ------------------------------------------------------------- channel
        let inputs = o(hs["inputs"])
        check("accept: th2 and sig_h") {
            try eq(try hostAcceptTh2(initJson: js(hs["init"]!), acceptJson: js(hs["accept"]!)), s(hs["th2_hex"]))
            try eq(hex(signingInput(label: .channelHost, payload: unhex(s(hs["th2_hex"])))), s(hs["sig_h_input_hex"]))
            try verifySignature(key: PublicKeyData(alg: .ed25519, raw: unhex(s(inputs["host_key_pub_hex"]))), label: .channelHost, payload: unhex(s(hs["th2_hex"])), signature: unhex(s(hs["sig_h_hex"])))
            let head = o(inputs["head"])
            try eq(try verifyHostAccept(initJson: js(hs["init"]!), acceptJson: js(hs["accept"]!), log: logL()), LogHead(seq: u(head["seq"]), hash: s(head["hash"])))
        }
        check("a rewritten head fails sig_h") {
            let neg = a(hs["negative"]).map(o).first { s($0["case"]) == "tampered_head" }!
            var accept = o(hs["accept"])
            accept["head"] = neg["head"]
            try eq(try hostAcceptTh2(initJson: js(hs["init"]!), acceptJson: js(accept)), s(neg["th2_hex"]))
            try throwsCode("handshake_failed") { _ = try verifyHostAccept(initJson: js(hs["init"]!), acceptJson: js(accept), log: logL()) }
        }
        check("sig_c over th3") {
            try eq(hex(signingInput(label: .channelClient, payload: unhex(s(hs["th3_hex"])))), s(hs["sig_c_input_hex"]))
            let pub = PublicKeyData(alg: .p256, raw: unhex(s(inputs["client_auth_pub_hex"])))
            try verifySignature(key: pub, label: .channelClient, payload: unhex(s(hs["th3_hex"])), signature: unhex(s(hs["sig_c_hex"])))
            var bad = unhex(s(hs["th3_hex"]))
            bad[0] ^= 1
            try throwsCode("bad_signature") { try verifySignature(key: pub, label: .channelClient, payload: bad, signature: unhex(s(hs["sig_c_hex"]))) }
        }

        // ------------------------------------------------------- browser grant
        check("browser grant: hash, issuer signature, sig_c") {
            let g = js(grant["grant"]!)
            let info = try parseBrowserGrant(grantJson: g)
            try eq(info.grantHash, s(grant["grant_hash_hex"]))
            try eq(info.issuer, "dev-phone")
            try eq(info.ops, ["view"])
            try eq(info.sessionId, "ses-aaaaaaaaaaaa")
            try eq(hex(try signedObjectInfo(json: g).signingInput), s(grant["signing_input_hex"]))
            try verifySignedObject(json: g, key: PublicKeyData(alg: .p256, raw: unhex(s(phoneAuth["pub_hex"]))))
            try throwsCode("bad_signature") { try verifySignedObject(json: g, key: PublicKeyData(alg: .p256, raw: unhex(s(key("dev-mac", "auth")["pub_hex"])))) }
            try verifySignature(key: PublicKeyData(alg: .p256, raw: unhex(s(o(keys["browser"])["pub_hex"]))), label: .channelClient, payload: unhex(s(grant["th3_hex"])), signature: unhex(s(grant["sig_c_hex"])))
        }

        // ---------------------------------------------------------------- push
        let nowP = u(push["verifier_now"])
        let opens = a(push["open"]).map(o)
        let secrets = o(push["recipient_secrets"])
        check("open hints verify and open for their device only") {
            for (i, h) in opens.enumerated() {
                let d = openDetails[i]
                let device = s(d["device_id"])
                let hint = try verifyPushHint(hintJson: js(h), log: logL(), nowMs: nowP, verifier: .client)
                try eq(hint.state(), .open(deviceId: device, encKid: s(d["enc_kid"]), sealedHash: s(d["sealed_hash"])))
                try eq(hex(try signedObjectInfo(json: js(h)).signingInput), s(d["signing_input_hex"]))
                #if canImport(CryptoKit)
                let keysCK = CryptoKitKeys()
                try keysCK.addX25519("enc", secret: unhex(s(secrets[device])))
                let provider: AppKeyProvider = keysCK
                #else
                let store = SoftwareKeyStore()
                try store.insertX25519(keyId: "enc", secret: unhex(s(secrets[device])))
                let provider = store.provider()
                #endif
                let plain = o(try JSONSerialization.jsonObject(with: utf8(s(d["plain_jcs"]))))
                try eq(try hint.open(provider: provider, encKeyId: "enc", deviceId: device), .approval(tool: s(plain["tool"]), summary: s(plain["summary"])))
                let other = device == "dev-phone" ? "dev-mac" : "dev-phone"
                try throwsCode("malformed") { _ = try hint.open(provider: provider, encKeyId: "enc", deviceId: other) }
            }
        }
        func providerFor(_ device: String) throws -> AppKeyProvider {
            #if canImport(CryptoKit)
            let keysCK = CryptoKitKeys()
            try keysCK.addX25519("enc", secret: unhex(s(secrets[device])))
            return keysCK
            #else
            let store = SoftwareKeyStore()
            try store.insertX25519(keyId: "enc", secret: unhex(s(secrets[device])))
            return store.provider()
            #endif
        }
        func verified(_ h: [String: Any]) throws -> PushHint {
            try verifyPushHint(hintJson: js(h), log: logL(), nowMs: nowP, verifier: .client)
        }
        // The task_status hints (designs/offline-tasks.md §4.4).
        let taskHints = a(push["task_status"]).map(o)
        let taskDetails = a(push["task_status_details"]).map(o)
        let taskAcks = a(push["task_status_acks"]).map(o)
        check("task_status hints verify and open for their sender only") {
            for (i, h) in taskHints.enumerated() {
                let d = taskDetails[i]
                let device = s(d["device_id"])
                let body = o(h["body"])
                let hint = try verified(h)
                try eq(hint.state(), .taskStatus(deviceId: device, encKid: s(d["enc_kid"]), sealedHash: s(d["sealed_hash"])))
                try eq(hex(try signedObjectInfo(json: js(h)).signingInput), s(d["signing_input_hex"]))
                try hint.checkSealed()
                try eq(hint.createdAt(), u(body["created_at"]))
                try eq(hint.expiresAt(), u(body["expires_at"]))
                try eq(try hint.task(), TaskHintRef(accountId: s(body["account_id"]), genesisHash: s(body["genesis_hash"]), hostId: s(body["host_id"]), hostTrustGen: u(body["host_trust_gen"]), hintId: s(body["hint_id"])))
                try throwsCode("malformed") { _ = try hint.approval() }
                try eq(canon(try JSONSerialization.jsonObject(with: utf8(hint.ackJson()))), canon(taskAcks[i]))
                let facts = o(d["facts"])
                guard let status = itemStatusRead(name: s(facts["state"])) else { throw Failure(description: "\(s(facts["state"])): no status") }
                let reason = s(facts["detail"]).isEmpty ? nil : itemReasonRead(status: status, text: s(facts["detail"]))
                try eq(try hint.open(provider: providerFor(device), encKeyId: "enc", deviceId: device), .taskStatus(taskId: s(facts["task_id"]), status: status, reason: reason))
                let other = device == "dev-phone" ? "dev-mac" : "dev-phone"
                try throwsCode("malformed") { _ = try hint.open(provider: providerFor(device), encKeyId: "enc", deviceId: other) }
            }
        }
        check("task_status hints: refusals, a later hint dominating, refused facts and acks") {
            func verdict(_ offer: HintOffer) -> String {
                switch offer {
                case .accepted: return "accepted"
                case .idempotent: return "idempotent"
                case .ignoredAfterResolved: return "ignored_after_resolved"
                }
            }
            for c in a(push["task_status_invalid"]).map(o) {
                for field in ["client", "relay"] {
                    let v: PushVerifier = field == "client" ? .client : .relay
                    let at = u(c["now"])
                    let book = PushHintBook()
                    for i in a(c["book"]) { _ = try book.offer(hint: verifyPushHint(hintJson: js(taskHints[Int(u(i))]), log: logL(), nowMs: at, verifier: v)) }
                    var got = ""
                    do {
                        got = verdict(try book.offer(hint: verifyPushHint(hintJson: js(c["hint"]!), log: logL(), nowMs: at, verifier: v)))
                    } catch let e as AtemError {
                        got = codeOf(e).0
                    }
                    try eq(got, s(c[field]), "\(s(c["name"])) (\(field))")
                }
            }
            for seq in a(push["task_status_sequences"]).map(o) {
                let book = PushHintBook()
                var verdicts: [String] = []
                for i in a(seq["hints"]) {
                    verdicts.append(verdict(try book.offer(hint: verifyPushHint(hintJson: js(taskHints[Int(u(i))]), log: logL(), nowMs: nowP, verifier: .relay))))
                }
                try eq(verdicts, a(seq["verdicts"]).map(s), s(seq["name"]))
            }
            // Well signed and well sealed, but sealed facts the sender
            // refuses: verified and kept, refused at open.
            for c in a(push["task_status_invalid_facts"]).map(o) {
                for verifier in [PushVerifier.client, PushVerifier.relay] {
                    _ = try verifyPushHint(hintJson: js(c["hint"]!), log: logL(), nowMs: nowP, verifier: verifier)
                }
                let hint = try verified(o(c["hint"]))
                try hint.checkSealed()
                let device = s(c["device_id"])
                try throwsCode(s(c["code"])) { _ = try hint.open(provider: providerFor(device), encKeyId: "enc", deviceId: device) }
            }
            // The unlock verifier refuses a task hint; an approval hint names
            // no task.
            try throwsCode("malformed") { _ = try verifyUnlockHint(hintJson: js(taskHints[0]), log: logL(), nowMs: nowP, verifier: .client) }
            try throwsCode("malformed") { _ = try verified(opens[0]).task() }
            // The ack entries, and those of the kind that don't read.
            let acks = try taskHints.map { try verified($0).ackJson() }
            try eq(try parsePushAck(messageJson: pushAckMessage(acks: acks)), acks)
            try eq(try acks.map { canon(try JSONSerialization.jsonObject(with: utf8($0))) }, taskAcks.map { canon($0) })
            for c in a(push["task_status_invalid_acks"]).map(o) {
                try throwsCode("malformed") { _ = try pushAckMessage(acks: [js(c["ack"]!)]) }
            }
        }
        // The astation_message hints (designs/messages-and-tasks.md §4.3): an
        // agent's message to the people in Astation, one hint to each member
        // device holding manage; its own verifier and object, as an unlock's
        // and a key need's.
        let messageHints = a(push["astation_message"]).map(o)
        let messageDetails = a(push["astation_message_details"]).map(o)
        let messageAcks = a(push["astation_message_acks"]).map(o)
        func verifiedMessage(_ h: [String: Any]) throws -> AstationMessageHint {
            try verifyAstationMessageHint(hintJson: js(h), log: logL(), nowMs: nowP, verifier: .client)
        }
        check("astation_message hints verify and open for their recipient only") {
            try eq(messageHints.count, 4)
            for (i, h) in messageHints.enumerated() {
                let d = messageDetails[i]
                let device = s(d["device_id"])
                let body = o(h["body"])
                let hint = try verifiedMessage(h)
                try eq(try verifyAstationMessageHint(hintJson: js(h), log: logL(), nowMs: nowP, verifier: .relay).json(), hint.json())
                try eq(hex(try signedObjectInfo(json: js(h)).signingInput), s(d["signing_input_hex"]))
                try hint.checkSealed()
                try eq(hint.createdAt(), u(body["created_at"]))
                try eq(hint.expiresAt(), u(body["expires_at"]))
                try eq(hint.hint(), TaskHintRef(accountId: s(body["account_id"]), genesisHash: s(body["genesis_hash"]), hostId: s(body["host_id"]), hostTrustGen: u(body["host_trust_gen"]), hintId: s(body["hint_id"])))
                try eq(hint.deviceId(), device)
                try eq(hint.encKid(), s(d["enc_kid"]))
                try eq(hint.sealedHash(), s(d["sealed_hash"]))
                try eq(canon(try JSONSerialization.jsonObject(with: utf8(hint.ackJson()))), canon(messageAcks[i]))
                let facts = o(d["facts"])
                try eq(try hint.open(provider: providerFor(device), encKeyId: "enc", deviceId: device), AstationMessageInfo(messageId: s(facts["message_id"]), fromSession: facts["from_session"] as? String, text: s(facts["text"])))
                let other = device == "dev-phone" ? "dev-mac" : "dev-phone"
                try throwsCode("malformed") { _ = try hint.open(provider: providerFor(device), encKeyId: "enc", deviceId: other) }
            }
        }
        check("astation_message hints: refusals, sequences, refused facts, the other kinds and acks") {
            func verdict(_ offer: HintOffer) -> String {
                switch offer {
                case .accepted: return "accepted"
                case .idempotent: return "idempotent"
                case .ignoredAfterResolved: return "ignored_after_resolved"
                }
            }
            let invalid = a(push["astation_message_invalid"]).map(o)
            try eq(invalid.count, 29)
            for c in invalid {
                for field in ["client", "relay"] {
                    let v: PushVerifier = field == "client" ? .client : .relay
                    let at = u(c["now"])
                    let book = PushHintBook()
                    for i in a(c["book"]) { _ = try book.offerAstationMessage(hint: verifyAstationMessageHint(hintJson: js(messageHints[Int(u(i))]), log: logL(), nowMs: at, verifier: v)) }
                    var got = ""
                    do {
                        got = verdict(try book.offerAstationMessage(hint: verifyAstationMessageHint(hintJson: js(c["hint"]!), log: logL(), nowMs: at, verifier: v)))
                    } catch let e as AtemError {
                        got = codeOf(e).0
                    }
                    try eq(got, s(c[field]), "\(s(c["name"])) (\(field))")
                }
            }
            // Nothing dominates a message's hint: the same bytes again are
            // idempotent, another hint for the same message and device a
            // duplicate.
            let sequences = a(push["astation_message_sequences"]).map(o)
            try eq(sequences.count, 6)
            for seq in sequences {
                let book = PushHintBook()
                var verdicts: [String] = []
                for i in a(seq["hints"]) {
                    do {
                        verdicts.append(verdict(try book.offerAstationMessage(hint: verifyAstationMessageHint(hintJson: js(messageHints[Int(u(i))]), log: logL(), nowMs: nowP, verifier: .relay))))
                    } catch let e as AtemError {
                        verdicts.append(codeOf(e).0)
                    }
                }
                try eq(verdicts, a(seq["verdicts"]).map(s), s(seq["name"]))
            }
            // Well signed and well sealed, but sealed facts the recipient
            // refuses: verified and kept, refused at open.
            let refusedFacts = a(push["astation_message_invalid_facts"]).map(o)
            try eq(refusedFacts.count, 11)
            for c in refusedFacts {
                for verifier in [PushVerifier.client, PushVerifier.relay] {
                    _ = try verifyAstationMessageHint(hintJson: js(c["hint"]!), log: logL(), nowMs: nowP, verifier: verifier)
                }
                let hint = try verifiedMessage(o(c["hint"]))
                try hint.checkSealed()
                let device = s(c["device_id"])
                try throwsCode(s(c["code"])) { _ = try hint.open(provider: providerFor(device), encKeyId: "enc", deviceId: device) }
            }
            // Each kind's verifier refuses the other kinds' hints (approvals
            // and task hints share verifyPushHint).
            let crossKind = a(push["astation_message_cross_kind"]).map(o)
            try eq(crossKind.count, 9)
            for c in crossKind {
                let source = push[s(c["from"])]!
                let hint: Any = c["index"] != nil ? a(source)[Int(u(c["index"]))] : source
                for v in [PushVerifier.client, PushVerifier.relay] {
                    try throwsCode(s(c["code"])) {
                        switch s(c["verifier"]) {
                        case "astation_message": _ = try verifyAstationMessageHint(hintJson: js(hint), log: logL(), nowMs: nowP, verifier: v)
                        case "unlock": _ = try verifyUnlockHint(hintJson: js(hint), log: logL(), nowMs: nowP, verifier: v)
                        case "key": _ = try verifyKeyHint(hintJson: js(hint), log: logL(), nowMs: nowP, verifier: v)
                        default: _ = try verifyPushHint(hintJson: js(hint), log: logL(), nowMs: nowP, verifier: v)
                        }
                    }
                }
            }
            // The ack entries, and those of the kind that don't read.
            let acks = try messageHints.map { try verifiedMessage($0).ackJson() }
            try eq(try parsePushAck(messageJson: pushAckMessage(acks: acks)), acks)
            try eq(try acks.map { canon(try JSONSerialization.jsonObject(with: utf8($0))) }, messageAcks.map { canon($0) })
            let badAcks = a(push["astation_message_invalid_acks"]).map(o)
            try eq(badAcks.count, 9)
            for c in badAcks {
                try throwsCode("malformed") { _ = try pushAckMessage(acks: [js(c["ack"]!)]) }
            }
        }
        let resolved = o(push["resolved"])
        let seenVec = o(push["seen"])
        check("resolved and seen") {
            let r = try verifyPushHint(hintJson: js(resolved), log: logL(), nowMs: nowP, verifier: .client)
            try eq(r.state(), .resolved(reason: "answered_remote", resolvedAt: u(o(resolved["body"])["resolved_at"])))
            let seen = try verifySeen(seenJson: js(seenVec), log: logL())
            try eq(seen.deviceId, "dev-phone")
            try eq(seen.seenAt, u(o(seenVec["body"])["seen_at"]))
            try eq(hex(try signedObjectInfo(json: js(seenVec)).signingInput), s(push["seen_signing_input_hex"]))
            try eq(try seenInWindow(seenJson: js(seenVec), log: logL(), openCreatedAt: u(o(opens[0]["body"])["created_at"])), true)
        }
        let invalid = a(push["invalid"]).map { js(o($0)["hint"]!) }
        check("invalid hints are refused for their reason") {
            for verifier in [PushVerifier.client, PushVerifier.relay] {
                try throwsCode("skew") { _ = try verifyPushHint(hintJson: invalid[0], log: logL(), nowMs: nowP, verifier: verifier) }
                try throwsCode("invalid_times") { _ = try verifyPushHint(hintJson: invalid[1], log: logL(), nowMs: nowP, verifier: verifier) }
                try throwsCode("invalid_times") { _ = try verifyPushHint(hintJson: invalid[2], log: logL(), nowMs: nowP, verifier: verifier) }
            }
            let book = PushHintBook()
            try eq(try book.offer(hint: verifyPushHint(hintJson: js(opens[0]), log: logL(), nowMs: nowP, verifier: .client)), .accepted)
            try eq(try book.offer(hint: verifyPushHint(hintJson: js(opens[0]), log: logL(), nowMs: nowP, verifier: .client)), .idempotent)
            try throwsCode("duplicate") { _ = try book.offer(hint: verifyPushHint(hintJson: invalid[3], log: logL(), nowMs: nowP, verifier: .client)) }
        }
        check("a resolved dominates its opens in either order") {
            let book = PushHintBook()
            try eq(try book.offer(hint: verifyPushHint(hintJson: js(resolved), log: logL(), nowMs: nowP, verifier: .client)), .accepted)
            try eq(try book.offer(hint: verifyPushHint(hintJson: js(opens[0]), log: logL(), nowMs: nowP, verifier: .client)), .ignoredAfterResolved)
            try eq(try book.isResolved(approval: verifyPushHint(hintJson: js(opens[1]), log: logL(), nowMs: nowP, verifier: .client).approval()), true)
        }
        check("tampered created_at fails the signature") {
            var h = opens[0]
            var body = o(h["body"])
            body["created_at"] = NSNumber(value: u(body["created_at"]) + 1)
            h["body"] = body
            try throwsCode("bad_signature") { _ = try verifyPushHint(hintJson: js(h), log: logL(), nowMs: nowP, verifier: .client) }
        }
        check("acks round trip") {
            let hint = try verifyPushHint(hintJson: js(opens[0]), log: logL(), nowMs: nowP, verifier: .client)
            try eq(try parsePushAck(messageJson: pushAckMessage(acks: [hint.ackJson()])), [hint.ackJson()])
        }
        check("schedule from the signed created_at, and the 15 s guard") {
            for (name, sent) in [("open_g75", false), ("open_g75001", true)] {
                let vec = o(push[name])
                let hint = try verifyPushHint(hintJson: js(vec), log: logL(), nowMs: u(o(vec["body"])["created_at"]), verifier: .client)
                let mobile = PushRecipient(deviceClass: .mobile, connected: false, immediateMobile: false)
                let stages = pushStages(createdAt: hint.createdAt(), recipient: mobile)
                try eq(stages, [PushStageDue(stage: .mobile, due: hint.createdAt() + 60000, providerPush: true)])
                try eq(pushSendNow(stage: .mobile, due: stages[0].due, now: stages[0].due, expiresAt: hint.expiresAt(), resolved: false, seen: false), sent)
                try eq(pushGuard(expiresAt: hint.expiresAt()), hint.expiresAt() - 15000)
            }
            let body = o(opens[0]["body"])
            let created = u(body["created_at"])
            let expires = u(body["expires_at"])
            let desktop = PushRecipient(deviceClass: .desktop, connected: false, immediateMobile: false)
            try eq(pushStages(createdAt: created, recipient: desktop), [PushStageDue(stage: .desktopOs, due: created, providerPush: true)])
            try eq(pushSendNow(stage: .mobile, due: created + 60000, now: created + 60000, expiresAt: expires, resolved: false, seen: true), false)
            try eq(pushNextDue(createdAt: created, expiresAt: expires, recipient: desktop, sent: [.desktopOs], now: created), nil)
        }

        let pairing = o(try load("r9-vectors-pairing"))
        check("verifyCommit host_trust_gen (r9-vectors-pairing)") {
            // The binding's reader, never JSONDecoder (it takes 3.0 as Int).
            let commits = o(pairing["verify_commit"])
            for c in a(commits["valid"]).map(o) {
                try eq(try verifyCommitHostTrustGen(messageJson: s(c["raw"])), u(c["host_trust_gen"]), s(c["case"]))
            }
            for c in a(commits["invalid"]).map(o) {
                do {
                    _ = try verifyCommitHostTrustGen(messageJson: s(c["raw"]))
                    throw Failure(description: "\(s(c["case"])) was accepted")
                } catch AtemError.Invalid {
                }
            }
        }

        // ------------------------------------------------------------ framing
        // The prompt framing (delegated host-work design III.2) over
        // designs/protocol/fixtures/host-work/: the escaping and the marker
        // check, the Unicode version they are pinned to, the preflight size
        // check and (a test-vectors build only) the rendering, byte for byte,
        // the host-result header's included (framing-host-result-v1.json).
        // Strings are compared as UTF-8: Swift's == is canonical equivalence.
        func loadWork(_ name: String) throws -> [String: Any] {
            o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("host-work").appendingPathComponent("\(name).json"))))
        }
        let framing = try loadWork("prompt-framing-v1")
        let framingSize = try loadWork("framing-size-v1")
        let framingHost = try loadWork("framing-host-result-v1")
        let framingPrompts = a(framing["prompts"]).map(o)
        func snapshot(_ kind: String, _ id: String, _ version: UInt64, _ text: String) -> [String: Any] {
            ["kind": kind, "id": id, "version": NSNumber(value: version), "digest": sha256Hex(text), "text": text]
        }
        // framingCheckedLen of a text, an optional mark (a host-work MarkTask
        // object) and snapshots (host-work ContextSnapshot objects): the
        // complete inputs.
        func checkedLen(_ text: String, _ mark: [String: Any]?, _ context: [[String: Any]]) throws -> UInt64 {
            try framingCheckedLen(text: text, markJson: mark.map { js($0) }, contextJson: js(context))
        }

        check("framing: Unicode version, escape cases, marker check (III.2)") {
            try eq(framingUnicodeVersion(), s(framing["unicode_version"]), "Unicode version")
            try eq(s(framing["unicode_version"]), "18.0.0")
            let cases = a(framing["escape"]).map(o)
            try eq(cases.count, 57)
            // The decoding kept the vectors' U+FEFF (see decodeVectors).
            try eq(cases.contains { s($0["text"]).unicodeScalars.first?.value == 0xFEFF }, true, "a text starting with U+FEFF reached the check")
            for c in cases {
                let name = s(c["name"])
                let r = framingEscape(text: s(c["text"]))
                try eq(Array(r.escaped.utf8), Array(s(c["escaped"]).utf8), name)
                try eq(UInt64(r.barsAdded), u(c["bars_added"]), name)
                // The marker check on each line (after the bars it already
                // starts with) agrees with where the escaping put its bars.
                let folding = linesWithoutLeadingBars(s(c["text"])).filter { framingFoldsToMarker(line: $0) }.count
                try eq(UInt64(folding), u(c["bars_added"]), "\(name): lines that fold")
            }
            for line in ["[atem]", "  [ATEM x", "[\u{410}\u{422}\u{415}\u{41c}]", "[a\u{fe0f}tem]"] {
                try eq(framingFoldsToMarker(line: line), true, line)
            }
            for line in ["", "x[atem]", "[ atem]", "|[atem]", "[atom]"] {
                try eq(framingFoldsToMarker(line: line), false, line)
            }
        }
        check("framing: rendered prompts byte for byte, tags from their bits (vectors only)") {
            let tag = s(framing["tag"])
            let bits = tagBitsOf(tag)
            try eq(framingPrompts.count, 12)
            for p in framingPrompts {
                let name = s(p["name"])
                let rendered = try framingRenderForVectors(inputJson: js(p["input"]!), tagBits: bits)
                try eq(Array(rendered.utf8), Array(s(p["rendered"]).utf8), name)
                try eq(UInt64(rendered.utf8.count), u(p["bytes"]), "\(name): bytes")
            }
            // Every tag of the vectors renders the prompt with that tag, on
            // Atem's own lines only (the sender's text is not touched, even
            // where it holds the vectors' tag).
            let first = framingPrompts[0]
            let old = "[atem \(tag)] "
            for t in a(framing["tags"]).map(o) {
                let fresh = "[atem \(s(t["tag"]))] "
                let expected = retagged(s(first["rendered"]), from: old, to: fresh)
                let tagBits = UInt64(s(t["bits"]), radix: 16)!
                let got = try framingRenderForVectors(inputJson: js(first["input"]!), tagBits: tagBits)
                try eq(Array(got.utf8), expected, s(t["bits"]))
            }
            // What the core refuses, and what is no input, is refused: a
            // snapshot whose text doesn't match its digest is never rendered.
            let input = o(framingPrompts[2]["input"])
            _ = try framingRenderForVectors(inputJson: js(input), tagBits: 1)
            var firstContext = o(a(input["context"])[0])
            firstContext["text"] = "not what the digest says"
            var tampered = input
            tampered["context"] = [firstContext]
            try throwsCode("malformed") { _ = try framingRenderForVectors(inputJson: js(tampered), tagBits: 1) }
            var headless = input
            headless["header"] = nil
            try throwsCode("malformed") { _ = try framingRenderForVectors(inputJson: js(headless), tagBits: 1) }
        }
        check("framing: the host-result header's prompts byte for byte, its refusals and its size (vectors only)") {
            // Another host's reply names that host and no session; the
            // file's tag, rule line and Unicode version are
            // prompt-framing-v1.json's.
            for key in ["tag", "rule", "unicode_version"] {
                try eq(Array(s(framingHost[key]).utf8), Array(s(framing[key]).utf8), key)
            }
            let tag = s(framingHost["tag"])
            let bits = tagBitsOf(tag)
            let prompts = a(framingHost["prompts"]).map(o)
            try eq(prompts.count, 4)
            // A rendered prompt's first and last lines (a line ends at "\n"
            // only), as UTF-8.
            func outerLines(_ rendered: String) -> (head: [UInt8], tail: [UInt8]) {
                let bytes = Array(rendered.utf8)
                let headEnd = bytes.firstIndex(of: 0x0A) ?? bytes.count
                let tailStart = bytes.lastIndex(of: 0x0A).map { $0 + 1 } ?? 0
                return (Array(bytes[..<headEnd]), Array(bytes[tailStart...]))
            }
            for p in prompts {
                let name = s(p["name"])
                let input = o(p["input"])
                let h = o(input["header"])
                try eq(s(h["kind"]), "host_result", name)
                try eq(h["session"] == nil, true, "\(name): no session")
                let rendered = try framingRenderForVectors(inputJson: js(input), tagBits: bits)
                try eq(Array(rendered.utf8), Array(s(p["rendered"]).utf8), name)
                try eq(UInt64(rendered.utf8.count), u(p["bytes"]), "\(name): bytes")
                // The agreed first line, from the input's own verified fields.
                let first = s(framingHost["first_line"])
                    .replacingOccurrences(of: "<task_id>", with: s(h["task_id"]))
                    .replacingOccurrences(of: "host:<host_id>", with: s(h["sender"]))
                try eq(outerLines(rendered).head, Array("[atem \(tag)] \(first)".utf8), "\(name): first line")
            }
            // What is never rendered: a host result naming a session, a
            // sender that isn't a host principal, and anything but another
            // host's reply as the runtime delivers it (a context read back,
            // a closing line, a mark, a screenshot).
            let refused = a(framingHost["refused"]).map(o)
            try eq(refused.count, 12)
            for r in refused {
                try throwsCode(s(r["code"])) { _ = try framingRenderForVectors(inputJson: js(r["input"]!), tagBits: bits) }
            }
            // The longest first and last lines are within the worst case the
            // size checks count, which is prompt-framing-v1.json's: the
            // bound doesn't move.
            let size = o(framingHost["size"])
            try eq(u(size["worst_case_lines"]), u(o(framing["size"])["worst_case_lines"]), "the worst case")
            let longest = prompts.map { p -> UInt64 in
                let lines = outerLines(s(p["rendered"]))
                return UInt64(lines.head.count + 1 + lines.tail.count + 1)
            }.max()!
            try eq(longest, u(size["longest_host_result_lines"]), "the longest lines")
            try eq(u(size["longest_host_result_lines"]) < u(size["worst_case_lines"]), true, "within the worst case")
        }
        check("framing: the size section (typical, worst, worst with a mark, at the bound)") {
            let size = o(framing["size"])
            func vault(_ id: String, _ version: UInt64, _ n: Int) -> [String: Any] {
                snapshot("vault", id, version, String(repeating: "c", count: n))
            }
            // A typical task: 5,120 bytes of context, a 1,024-byte prompt.
            let typical = try checkedLen(String(repeating: "t", count: 1024), nil, [vault("api-contract", 3, 5120)])
            try eq(typical - 1024 - 5120, u(o(size["typical"])["checked_atem_bytes"]), "typical")
            // The worst: eight 1,000-byte contexts with 128-byte ids and
            // 16-digit versions, a 1,000-byte prompt.
            var worst: [[String: Any]] = []
            for i in 0..<8 {
                worst.append(snapshot("memory", "\(i)" + String(repeating: "m", count: 127), 9_007_199_254_740_991, String(repeating: "c", count: 1000)))
            }
            let text = String(repeating: "t", count: 1000)
            let worstLen = try checkedLen(text, nil, worst)
            try eq(worstLen - 1000 - 8 * 1000, u(o(size["worst"])["checked_atem_bytes"]), "worst")
            // The same with a mark (the vectors' own, with a 128-byte mark id).
            let withMark = framingPrompts.first(where: { o($0["input"])["mark"] != nil })!
            var mark = o(o(withMark["input"])["mark"])
            mark["mark_id"] = String(repeating: "k", count: 128)
            try eq(try checkedLen(text, mark, worst), u(o(size["worst_mark"])["checked_bytes"]), "worst with a mark")
            // At the bound: one byte more is over it.
            let n = Int(u(o(size["at_bound"])["context_bytes"]))
            func at(_ k: Int) throws -> UInt64 {
                try checkedLen("x", nil, [snapshot("vault", "c", 1, String(repeating: "y", count: k))])
            }
            let bound = u(framingSize["max_prompt_bytes"])
            try eq(try at(n), u(o(size["at_bound"])["checked_len"]), "at the bound")
            try eq(try at(n), bound, "exactly the bound")
            try eq(try at(n + 1), bound + 1, "one byte over")
        }
        check("framing: every framing-size-v1 case with its complete inputs") {
            try eq(u(framingSize["max_prompt_bytes"]), 32768)
            try eq(u(framingSize["attachment_reserve"]), 4096)
            let cases = a(framingSize["cases"]).map(o)
            if cases.count < 10 { throw Failure(description: "only \(cases.count) cases") }
            for c in cases {
                let got = try framingCheckedLen(text: s(c["text"]), markJson: c["mark"].map { js($0) }, contextJson: js(c["context"]!))
                try eq(got, u(c["checked_len"]), s(c["name"]))
            }
            // What the preflight takes is exactly the host-work shapes:
            // anything else is refused, never read loosely.
            let okContext = js([snapshot("vault", "a", 1, "x")])
            _ = try framingCheckedLen(text: "t", markJson: nil, contextJson: "[]")
            _ = try framingCheckedLen(text: "t", markJson: nil, contextJson: okContext)
            let dup = okContext.replacingOccurrences(of: "\"id\":\"a\"", with: "\"id\":\"a\",\"id\":\"b\"")
            let float = okContext.replacingOccurrences(of: "\"version\":1", with: "\"version\":1.5")
            if dup == okContext || float == okContext { throw Failure(description: "the refusal inputs changed nothing") }
            try throwsCode("not_strict_json") { _ = try framingCheckedLen(text: "t", markJson: nil, contextJson: "[") }
            try throwsCode("not_strict_json") { _ = try framingCheckedLen(text: "t", markJson: nil, contextJson: dup) }
            try throwsCode("not_strict_json") { _ = try framingCheckedLen(text: "t", markJson: nil, contextJson: float) }
            for context in [
                "{}",
                "null",
                #"[{"kind":"vault","id":"a","version":1,"digest":"d"}]"#,
                #"[{"kind":"notes","id":"a","version":1,"digest":"d","text":"x"}]"#,
            ] {
                try throwsCode("malformed") { _ = try framingCheckedLen(text: "t", markJson: nil, contextJson: context) }
            }
            for mark in ["null", "{}", "[]", #"{"mark_id":"m"}"#] {
                try throwsCode("malformed") { _ = try framingCheckedLen(text: "t", markJson: mark, contextJson: "[]") }
            }
        }

        // ---------------------------------------------------------- host work
        // A task's result_id (host-work-v1 §11.5) over
        // designs/protocol/fixtures/host-work/requests-v1.json: the known
        // answers (`result_ids`) and an app's own reply check on each
        // `answers` case (a reply answers its reply_query only with the asked
        // task's result_id; no reply yet always does). The connection applies
        // the same check to every result it reads.
        let requests = try loadWork("requests-v1")
        check("host work: result_id known answers and the reply check (§11.5)") {
            let known = a(requests["result_ids"]).map(o)
            try eq(known.count, 2)
            for c in known {
                try eq(hostWorkResultId(taskId: s(c["task_id"])), s(c["result_id"]), s(c["name"]))
            }
            let replies = a(requests["answers"]).map(o).filter {
                s(o(o($0["result"])["result"])["kind"]) == "reply" && s(o(o($0["request"])["data"])["op"]) == "reply_query"
            }
            try eq(replies.count, 7)
            for c in replies {
                let reply = o(o(c["result"])["result"])["reply"]
                let task = s(o(o(c["request"])["data"])["task_id"])
                let ok = reply is NSNull || s(o(reply)["result_id"]) == hostWorkResultId(taskId: task)
                try eq(ok, c["answers"] as! Bool, s(c["name"]))
            }
        }
        // Every request case read as the core reads it (what sendJson
        // seals). And every answers case correlated
        // as the connection correlates a result it reads.
        check("host work: request vectors and result correlation") {
            let cases = a(requests["cases"]).map(o)
            for c in cases {
                let text = c["raw"] != nil ? s(c["raw"]) : js(o(c["message"]))
                try eq(hostWorkRequestValid(messageJson: text), c["valid"] as! Bool, s(c["name"]))
            }
            for name in ["enqueue_to_a_group", "enqueue_with_a_mark", "approved_profile_launch_workspace_id", "approved_profile_launch_workspace_path", "approved_profile_launch_workspace_create", "workspace_list", "workspace_browse_root", "workspace_delete", "agent_options", "launch_report", "launch_sign_in_code", "launch_with_auth_none", "launch_with_auth_and_model"] {
                try eq(cases.contains { s($0["name"]) == name && ($0["valid"] as! Bool) }, true, name)
            }
            // A launch without its workspace isn't sealed any more
            // (host.workspaces).
            for name in ["approved_profile_launch_without_workspace", "launch_without_workspace_is_refused"] {
                try eq(cases.contains { s($0["name"]) == name && !($0["valid"] as! Bool) }, true, name)
            }
            try eq(hostWorkRequestValid(messageJson: "not json"), false)
            let answers = a(requests["answers"]).map(o)
            try eq(answers.count, 61)
            for c in answers {
                try eq(hostWorkResultAnswers(requestJson: js(o(c["request"])), resultJson: js(o(c["result"]))), c["answers"] as! Bool, s(c["name"]))
            }
            // Read as strictly as the connection reads a record: a duplicate
            // key (here a wrong `re` before the right one) is no result.
            let answering = answers.first { $0["answers"] as! Bool }!
            let doubled = #"{"re":"99999999-9999-4999-8999-999999999999","# + String(js(o(answering["result"])).dropFirst())
            try eq(hostWorkResultAnswers(requestJson: js(o(answering["request"])), resultJson: doubled), false, "a duplicate key")
        }

        // A reply_query of a task (host-work-v1 §4 "Reply"): the request
        // reads and its UUID v5, uppercase, version 3 and variant forms
        // don't; no reply yet and a reply in each state answer it, each with
        // the task's own result_id; another task's reply, the same reply to
        // a work_query and a task's status to the reply_query answer nothing.
        check("host work: a task's replies answer its reply_query (§4)") {
            func named(_ list: String, _ name: String) throws -> [String: Any] {
                guard let c = a(requests[list]).map(o).first(where: { s($0["name"]) == name }) else {
                    throw Failure(description: "\(name) missing")
                }
                return c
            }
            for (name, valid) in [
                ("reply_query", true),
                ("reply_query_task_id_version_5", false),
                ("reply_query_task_id_upper_case", false),
                ("reply_query_task_id_version_3", false),
                ("reply_query_task_id_variant", false),
            ] {
                let c = try named("cases", name)
                try eq(c["valid"] as! Bool, valid, name)
                try eq(hostWorkRequestValid(messageJson: js(o(c["message"]))), valid, name)
            }
            let asked = try named("cases", "reply_query")
            let task = s(o(o(asked["message"])["data"])["task_id"])
            let states: [(String, String?)] = [
                ("null_reply_answers", nil),
                ("reply_publishing_answers_its_task", "publishing"),
                ("reply_submitted_answers_its_task", "submitted"),
                ("reply_refused_answers_its_task", "refused"),
                ("reply_dropped_answers_its_task", "submitted"),
            ]
            for (name, state) in states {
                let c = try named("answers", name)
                let data = o(o(c["request"])["data"])
                try eq(s(data["op"]), "reply_query", name)
                try eq(s(data["task_id"]), task, name)
                let reply = o(o(c["result"])["result"])["reply"]
                if let state = state {
                    try eq(s(o(reply)["state"]), state, name)
                    try eq(s(o(reply)["result_id"]), hostWorkResultId(taskId: task), name)
                } else {
                    try eq(reply is NSNull, true, name)
                }
                try eq(hostWorkResultAnswers(requestJson: js(o(c["request"])), resultJson: js(o(c["result"]))), true, name)
            }
            let droppedCase = try named("answers", "reply_dropped_answers_its_task")
            let dropped = o(o(o(droppedCase["result"])["result"])["reply"])
            try eq(dropped["dropped"] as! Bool, true)
            for name in [
                "reply_for_another_task_does_not_answer",
                "a_reply_does_not_answer_a_work_query",
                "an_item_does_not_answer_a_reply_query",
            ] {
                let c = try named("answers", name)
                try eq(s(o(o(c["request"])["data"])["task_id"]), task, name)
                try eq(hostWorkResultAnswers(requestJson: js(o(c["request"])), resultJson: js(o(c["result"]))), false, name)
            }
        }

        // Every reply result of the vectors (results, host-work-v1 §4
        // "Reply") through hostWorkResultAnswers, as the answer to the
        // reply_query of the task (reply_query,
        // whose id and host every result names): as written, a case answers
        // exactly when it is valid and its result_id is the task's
        // (reply_submitted's and reply_dropped's name no task, so they
        // don't); moved to the task's result_id (each case whose own
        // is a lowercase UUID v5: not the two about the id's form), exactly
        // when it is valid.
        check("host work: reply results read as the core reads them (§4)") {
            guard let asked = a(requests["cases"]).map(o).first(where: { s($0["name"]) == "reply_query" }) else {
                throw Failure(description: "reply_query missing")
            }
            let request = js(o(asked["message"]))
            let derived = hostWorkResultId(taskId: s(o(o(asked["message"])["data"])["task_id"]))
            let replies = a(requests["results"]).map(o).filter { s(o(o($0["result"])["result"])["kind"]) == "reply" }
            try eq(replies.count, 13)
            let lowercaseV5 = try NSRegularExpression(pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
            var moved = 0
            for c in replies {
                let valid = c["valid"] as! Bool
                let result = o(c["result"])
                let id = s(o(o(result["result"])["reply"])["result_id"])
                try eq(hostWorkResultAnswers(requestJson: request, resultJson: js(result)), valid && id == derived, s(c["name"]))
                if lowercaseV5.firstMatch(in: id, range: NSRange(id.startIndex..., in: id)) != nil {
                    var body = o(result["result"])
                    var reply = o(body["reply"])
                    reply["result_id"] = derived
                    body["reply"] = reply
                    var movedResult = result
                    movedResult["result"] = body
                    try eq(hostWorkResultAnswers(requestJson: request, resultJson: js(movedResult)), valid, "\(s(c["name"])): as the task's")
                    moved += 1
                }
            }
            try eq(moved, 11)
        }

        // Every item result of the vectors (results,
        // designs/messages-and-tasks.md §4.2) through hostWorkResultAnswers,
        // as the answer to the work_query of its own task (work_query, whose
        // id and host every result names, with the item's id): it answers
        // exactly when it is valid.
        check("host work: item results read as the core reads them") {
            guard let queryCase = a(requests["cases"]).map(o).first(where: { s($0["name"]) == "work_query" }) else {
                throw Failure(description: "work_query missing")
            }
            let query = o(queryCase["message"])
            try eq(hostWorkRequestValid(messageJson: js(query)), true, "work_query")
            let results = a(requests["results"]).map(o).filter { s(o(o($0["result"])["result"])["kind"]) == "item" }
            try eq(results.count, 12)
            for c in results {
                let result = o(c["result"])
                var data = o(query["data"])
                data["task_id"] = o(o(result["result"])["item"])["id"]
                var request = query
                request["data"] = data
                try eq(hostWorkResultAnswers(requestJson: js(request), resultJson: js(result)), c["valid"] as! Bool, s(c["name"]))
            }
        }

        // Every workspaces, browse, workspace_deleted, launch and
        // launch_report result of the vectors (results; host.workspaces,
        // host.agent_options) through hostWorkResultAnswers, as the answer to
        // its request (workspace_list, workspace_browse_subdirectory,
        // workspace_delete, recover_launch and launch_report, whose id, host,
        // directory, workspace and launch every result of that kind names):
        // it answers exactly when it is valid. A launch's refusal is a
        // string: settings_args (the agent's arguments passing --settings, in
        // every mode) apart from settings_key (a key found in settings), and
        // codex_args (Codex's arguments that would take a credentials launch
        // past the key proxy).
        check("host work: workspace results read as the core reads them (host.workspaces)") {
            for (kind, name, count) in [
                ("workspaces", "workspace_list", 78),
                ("browse", "workspace_browse_subdirectory", 45),
                ("workspace_deleted", "workspace_delete", 6),
                ("launch", "recover_launch", 22),
                ("launch_report", "launch_report", 79),
            ] {
                guard let c = a(requests["cases"]).map(o).first(where: { s($0["name"]) == name }) else {
                    throw Failure(description: "\(name) missing")
                }
                let request = js(o(c["message"]))
                try eq(hostWorkRequestValid(messageJson: request), true, name)
                let results = a(requests["results"]).map(o).filter { s(o(o($0["result"])["result"])["kind"]) == kind }
                try eq(results.count, count, kind)
                try eq(results.contains { $0["valid"] as! Bool }, true, "\(kind): a valid result")
                for r in results {
                    try eq(hostWorkResultAnswers(requestJson: request, resultJson: js(o(r["result"]))), r["valid"] as! Bool, s(r["name"]))
                }
            }
            let refused = a(requests["results"]).map(o)
                .filter { ($0["valid"] as! Bool) && s(o(o($0["result"])["result"])["kind"]) == "launch_report" }
                .map { o(o(o($0["result"])["result"])["report"]) }
                .filter { ($0["refusal"] as? String) == "settings_args" }
                .map { [s(o($0["auth"])["mode"]), s(o($0["auth"])["check"])] }
            try eq(refused, [["oauth", "refused"], ["credentials", "refused"], ["none", "refused"], ["env", "refused"]], "settings_args")
        }

        // work_interrupt's rollback (host.interrupt_rollback; owner decision
        // 2026-12-15, for Astation's agreement) and every gate case: whether
        // a host whose welcome lists `features` takes the named request, as
        // sendJson checks it before sealing (its op's feature, and each
        // gated form's own: rollback needs host.interrupt_rollback beside
        // host.work). hostWorkInterruptRollbackAllowed holds only with
        // both listed.
        check("host work: the gates, work_interrupt's rollback among them") {
            let cases = a(requests["cases"]).map(o)
            func named(_ name: String) throws -> [String: Any] {
                guard let c = cases.first(where: { s($0["name"]) == name }) else {
                    throw Failure(description: "\(name) missing")
                }
                return c
            }
            try eq(try named("work_interrupt_with_rollback")["valid"] as! Bool, true, "work_interrupt_with_rollback")
            for name in ["work_interrupt_rollback_of_itself", "work_interrupt_rollback_task_id_must_be_uuid_v4", "work_interrupt_rollback_unknown_field", "work_interrupt_rollback_null"] {
                try eq(try named(name)["valid"] as! Bool, false, name)
            }
            let gates = a(requests["gates"]).map(o)
            try eq(gates.count, 8)
            for g in gates {
                let features = a(g["features"]).map { s($0) }
                let message = o(try named(s(g["request"]))["message"])
                try eq(hostWorkRequestAvailable(messageJson: js(message), features: features), g["available"] as! Bool, s(g["name"]))
            }
            try eq(hostWorkRequestAvailable(messageJson: "not json", features: ["host.work"]), false, "not json")
            try eq(hostWorkInterruptRollbackAllowed(features: ["host.work", "host.interrupt_rollback"]), true, "both features")
            try eq(hostWorkInterruptRollbackAllowed(features: ["host.work"]), false, "host.work alone")
            try eq(hostWorkInterruptRollbackAllowed(features: ["host.interrupt_rollback"]), false, "host.interrupt_rollback alone")
            try eq(hostWorkInterruptRollbackAllowed(features: []), false, "none")
        }

        // A work_interrupt refused for its rollback part (host-work-v1
        // §11.2; agreed with Astation, #120 7808168877): each
        // rollback_refusals case's verdict is hostWorkRollbackRefused's (the
        // stop alone would be served), and the host's own reasons are
        // hostWorkRollbackRefusalTexts' after its prefix.
        check("host work: rollback refusals") {
            let refusals = a(requests["rollback_refusals"]).map(o)
            try eq(refusals.count, 9)
            for c in refusals {
                try eq(hostWorkRollbackRefused(detail: s(c["detail"])), c["rollback_refused"] as! Bool, s(c["name"]))
            }
            let texts = hostWorkRollbackRefusalTexts()
            func detail(_ name: String) -> String {
                s(refusals.first(where: { s($0["name"]) == name })?["detail"])
            }
            try eq(detail("rollback_of_a_rollback"), texts.prefix + texts.rollbackOfARollback, "rollback_of_a_rollback")
            try eq(detail("already_rolled_back"), texts.prefix + texts.alreadyRolledBack, "already_rolled_back")
        }

        // Items of v0.20.0 (designs/messages-and-tasks.md) over
        // designs/protocol/fixtures/host-work/items-v1.json: a message or a
        // task, its eight statuses and their reasons, an item's status and
        // an activity entry as an app reads them, addresses, a channel
        // request's target, and the eight requests (work_resume, work_done,
        // work_cancel, work_query, message_publish, message_query,
        // work_interrupt and activity_list) with their results and
        // activity_changed. A refused value is `malformed` with the core's
        // reason (the vectors' `why`) as its detail.
        let items = try loadWork("items-v1")
        func refusedFor(_ why: String, _ what: String, _ f: () throws -> Void) throws {
            do {
                try f()
            } catch let e as AtemError {
                let (code, detail) = codeOf(e)
                if code == "malformed" && detail == why { return }
                throw Failure(description: "\(what): expected malformed/\(why), got \(code)/\(detail ?? "")")
            }
            throw Failure(description: "\(what): expected malformed/\(why), nothing thrown")
        }
        // A case's name as the vectors write it (`needsADecision` is
        // `needs_a_decision`).
        func snake(_ name: String) -> String {
            var out = ""
            for c in name {
                if c.isUppercase { out += "_" + c.lowercased() } else { out.append(c) }
            }
            return out
        }
        // What was read, written again as the vectors write it.
        func reasonObject(_ r: ItemReason) -> [String: Any] {
            var out: [String: Any] = ["name": snake(String(describing: r.kind))]
            if let host = r.host { out["host"] = host }
            if let k = r.k, let n = r.n {
                out["k"] = NSNumber(value: k)
                out["n"] = NSNumber(value: n)
            }
            if !r.sessions.isEmpty { out["sessions"] = r.sessions }
            if let turnOver = r.turnOver { out["turn_over"] = turnOver }
            return out
        }
        func itemObject(_ i: ItemInfo) throws -> [String: Any] {
            var out: [String: Any] = [
                "id": i.id, "kind": String(describing: i.kind), "status": itemStatusInfo(status: i.status).name,
                "n": NSNumber(value: i.n), "at": NSNumber(value: i.at),
            ]
            if let reason = i.reason { out["reason"] = reason.text }
            if let content = i.content {
                out["text"] = content.text
                out["context"] = try content.context.map { try JSONSerialization.jsonObject(with: utf8($0)) }
                if let from = content.fromSession { out["from_session"] = from }
            }
            return out
        }
        func entryObject(_ e: ActivityEntry) -> [String: Any] {
            var out: [String: Any] = [
                "seq": NSNumber(value: e.seq), "id": e.id, "kind": String(describing: e.kind),
                "status": itemStatusInfo(status: e.status).name, "n": NSNumber(value: e.n),
                "created_at": NSNumber(value: e.createdAt), "changed_at": NSNumber(value: e.changedAt),
            ]
            if let group = e.groupId { out["group_id"] = group }
            if let schedule = e.scheduleId { out["schedule_id"] = schedule }
            var from: [String: Any] = ["sender": e.from.sender]
            if let session = e.from.session { from["session"] = session }
            out["from"] = from
            switch e.to {
            case .astation:
                out["to"] = ["astation": true]
            case let .host(hostId, sessions):
                var to: [String: Any] = ["host_id": hostId]
                if !sessions.isEmpty { to["sessions"] = sessions }
                out["to"] = to
            }
            if let reason = e.reason { out["reason"] = reason.text }
            return out
        }
        // The builder call for a `target` object's members; nil for one the
        // builders' arguments can't express (a member of another type or one
        // they don't have, both forms or neither).
        func targetBuilder(_ target: Any?) -> (() throws -> String)? {
            guard let t = target as? [String: Any] else { return nil }
            let known = ["account_id", "atem_device_id", "host_trust_gen", "session_id", "process_gen", "group_id", "repo", "session"]
            if t.keys.contains(where: { !known.contains($0) }) { return nil }
            func text(_ k: String) -> String? { t[k] as? String }
            guard let account = text("account_id"), let device = text("atem_device_id"),
                  let generation = (t["host_trust_gen"] as? NSNumber)?.uint64Value else { return nil }
            let aimed = ["session_id", "process_gen", "group_id", "repo", "session"].filter { t[$0] != nil }
            if t["session_id"] != nil || t["process_gen"] != nil {
                guard aimed.count == 2, let sessionId = text("session_id"), let processGen = text("process_gen") else { return nil }
                return { try itemTargetSession(accountId: account, atemDeviceId: device, hostTrustGen: generation, sessionId: sessionId, processGen: processGen) }
            }
            guard let group = text("group_id"), !aimed.contains(where: { text($0) == nil }) else { return nil }
            return { try itemTargetGroup(accountId: account, atemDeviceId: device, hostTrustGen: generation, groupId: group, repo: text("repo"), session: text("session")) }
        }
        check("items: every status and reason reads as the vectors say (§5, §6)") {
            let statuses = a(items["statuses"]).map(o)
            try eq(statuses.count, 8)
            func status(_ name: Any?) throws -> ItemStatus {
                guard let status = itemStatusRead(name: s(name)) else { throw Failure(description: "\(s(name)): no status") }
                return status
            }
            for c in statuses {
                let st = try status(c["status"])
                let info = itemStatusInfo(status: st)
                let read: [String: Any] = ["status": info.name, "finished_message": itemFinished(kind: .message, status: st), "finished_task": itemFinished(kind: .task, status: st), "receipt": info.inReceipt, "message": info.message, "task": info.task]
                try eq(canon(read), canon(c), s(c["status"]))
            }
            for name in ["", "Sent", "done", "failed"] { try eq(itemStatusRead(name: name), nil as ItemStatus?, name) }
            let reasons = a(items["reasons"]).map(o)
            try eq(reasons.count, 28)
            for c in reasons {
                guard let reason = itemReasonRead(status: try status(c["status"]), text: s(c["text"])) else { throw Failure(description: "\(s(c["text"])): refused") }
                try eq(Array(reason.text.utf8), Array(s(c["text"]).utf8))
                try eq(canon(reasonObject(reason)), canon(c["reason"]!), s(c["text"]))
            }
            // A text the table doesn't hold beside that status keeps its
            // text.
            let unknown = a(items["reasons_unknown"]).map(o)
            try eq(unknown.count, 30)
            for c in unknown {
                guard let reason = itemReasonRead(status: try status(c["status"]), text: s(c["text"])) else { throw Failure(description: "\(s(c["text"])): refused") }
                try eq(Array(reason.text.utf8), Array(s(c["text"]).utf8))
                try eq(canon(reasonObject(reason)), canon(["name": "unknown"]), s(c["text"]))
            }
            let refused = a(items["reasons_refused"]).map(o)
            try eq(refused.count, 10)
            for c in refused {
                for st in statuses {
                    try eq(itemReasonRead(status: try status(st["status"]), text: s(c["text"])), nil as ItemReason?, "\(s(c["name"])) beside \(s(st["status"]))")
                }
            }
        }
        check("items: items, entries and addresses read as the vectors say; targets are built (§3, §4, §12)") {
            let read = a(items["items"]).map(o)
            try eq(read.count, 26)
            for c in read {
                let item = o(c["result"])["item"]!
                try eq(canon(try itemObject(try itemRead(itemJson: js(item)))), canon(item), s(c["name"]))
            }
            // A sending host's own status of an item it sent, before the
            // target's first receipt: sent, relayed, or a cancelled it
            // recorded, with n 0.
            let own = try read.map { try itemRead(itemJson: js(o($0["result"])["item"]!)) }.filter { $0.n == 0 }
            try eq(own.count, 7)
            try eq(Set(own.map { itemStatusInfo(status: $0.status).name }).sorted(), ["cancelled", "relayed", "sent"])
            let refused = a(items["items_refused"]).map(o)
            try eq(refused.count, 47)
            for c in refused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try itemRead(itemJson: js(o(c["result"])["item"]!)) } }
            try throwsCode("not_strict_json") { _ = try itemRead(itemJson: "{\"n\":1,\"n\":2}") }
            // Of two statuses of one item on one host, the higher counter is
            // kept.
            try eq(itemReplaces(n: 2, heldN: 1), true)
            try eq(itemReplaces(n: 1, heldN: 1), false)
            try eq(itemReplaces(n: 1, heldN: 2), false)
            let entries = a(items["entries"]).map(o)
            try eq(entries.count, 12)
            for c in entries { try eq(canon(entryObject(try activityEntryRead(entryJson: js(c["entry"]!)))), canon(c["entry"]!), s(c["name"])) }
            let entriesRefused = a(items["entries_refused"]).map(o)
            try eq(entriesRefused.count, 44)
            for c in entriesRefused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try activityEntryRead(entryJson: js(c["entry"]!)) } }
            let addresses = a(items["addresses"]).map(o)
            try eq(addresses.count, 15)
            for c in addresses {
                let text = s(c["text"])
                let address = try itemAddressParse(text: text)
                if c["astation"] as? Bool == true {
                    try eq(address, .astation, text)
                    continue
                }
                let host = c["host"] as? String
                let repo = c["repo"] as? String
                let session = c["session"] as? String
                try eq(address, .group(group: s(c["group"]), host: host, repo: repo, session: session), text)
                try eq(try itemAddressFormat(group: s(c["group"]), host: host, repo: repo, session: session), text, "\(text): formatted")
            }
            try eq(try itemAddressParse(text: "Astation"), .astation, "the word in any case")
            let addressesRefused = a(items["addresses_refused"]).map(o)
            try eq(addressesRefused.count, 27)
            for c in addressesRefused { try refusedFor(s(c["why"]), s(c["text"])) { _ = try itemAddressParse(text: s(c["text"])) } }
            try refusedFor("host", "a repo part with no host part") { _ = try itemAddressFormat(group: "atem", host: nil, repo: "atem", session: nil) }
            try refusedFor("group", "the word is no group") { _ = try itemAddressFormat(group: "astation", host: nil, repo: nil, session: nil) }
            let targets = a(items["targets"]).map(o)
            try eq(targets.count, 6)
            for c in targets {
                guard let build = targetBuilder(c["target"]) else { throw Failure(description: "\(s(c["name"])): no builder") }
                try eq(try build(), try canonicalJson(json: js(c["target"]!)), s(c["name"]))
            }
            // The refused targets the builders' arguments can express, each
            // with its reason; the others can't be asked of a builder at all.
            let targetsRefused = a(items["targets_refused"]).map(o)
            try eq(targetsRefused.count, 22)
            var built: [String] = []
            for c in targetsRefused {
                guard let build = targetBuilder(c["target"]) else { continue }
                try refusedFor(s(c["why"]), s(c["name"])) { _ = try build() }
                built.append(s(c["name"]))
            }
            try eq(built.count, 10, "the refused targets a builder is asked for: \(built)")
        }
        // A `work_interrupt` that carries a `rollback`: it needs
        // `host.interrupt_rollback` beside its feature, and a gate names it
        // with `rollback: true`.
        func asksRollback(_ c: [String: Any]) -> Bool { o(o(c["message"])["data"])["rollback"] != nil }
        check("items: the eight requests, their results and activity_changed (§4.2, §9, §12)") {
            func session(_ data: Any) -> String { js(["type": "session", "data": data] as [String: Any]) }
            func dataOf(_ c: [String: Any]) -> [String: Any] { o(o(c["message"])["data"]) }
            let asked = a(items["requests"]).map(o)
            try eq(asked.count, 13)
            for c in asked {
                let message = js(c["message"]!)
                try itemRequestCheck(messageJson: message)
                try eq(itemRequestAvailable(messageJson: message, features: [s(c["feature"])]), !asksRollback(c), "\(s(c["name"])): its feature")
                try eq(itemRequestAvailable(messageJson: message, features: [s(c["feature"]), "host.interrupt_rollback"]), true, "\(s(c["name"])): its feature and a rollback's")
                try eq(itemRequestAvailable(messageJson: message, features: []), false, "\(s(c["name"])): no feature")
            }
            let askedRefused = a(items["requests_refused"]).map(o)
            try eq(askedRefused.count, 47)
            for c in askedRefused {
                let message = js(c["message"]!)
                try refusedFor(s(c["why"]), s(c["name"])) { try itemRequestCheck(messageJson: message) }
                try eq(itemRequestAvailable(messageJson: message, features: ["host.work", "host.activity"]), false, s(c["name"]))
            }
            let gates = a(items["gates"]).map(o)
            try eq(gates.count, 20)
            for g in gates {
                let rollback = (g["rollback"] as? Bool) == true
                guard let request = asked.first(where: { s(dataOf($0)["op"]) == s(g["request"]) && asksRollback($0) == rollback }) else { throw Failure(description: "\(s(g["request"])): no request") }
                try eq(itemRequestAvailable(messageJson: js(request["message"]!), features: a(g["features"]).map(s)), g["available"] as! Bool, js(g))
            }
            try throwsCode("not_strict_json") { try itemRequestCheck(messageJson: "not json") }
            try refusedFor("not a session message", "a request's data alone") { try itemRequestCheck(messageJson: js(dataOf(asked[0]))) }
            // A result as the Family event carries it: the whole session
            // message.
            let results = a(items["results"]).map(o)
            try eq(results.count, 18)
            for c in results {
                let result = o(c["result"])
                let read = try itemResultRead(messageJson: session(result))
                try eq(read.id, s(result["id"]), s(c["name"]))
                try eq(read.re, s(result["re"]), s(c["name"]))
                var body: [String: Any] = [:]
                switch read.result {
                case let .item(item):
                    let object = try itemObject(item)
                    body = ["kind": "item", "item": object]
                case let .activity(page):
                    body = ["kind": "activity", "entries": page.entries.map { entryObject($0) }, "next": NSNumber(value: page.next), "more": page.more]
                default:
                    // The schedules' are in schedules-v1.json.
                    throw Failure(description: "\(s(c["name"])): no item's result")
                }
                try eq(canon(body), canon(result["result"]!), s(c["name"]))
                try refusedFor("not a session message", s(c["name"])) { _ = try itemResultRead(messageJson: js(result)) }
            }
            let resultsRefused = a(items["results_refused"]).map(o)
            try eq(resultsRefused.count, 19)
            for c in resultsRefused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try itemResultRead(messageJson: session(c["result"]!)) } }
            let answers = a(items["answers"]).map(o)
            try eq(answers.count, 48)
            for c in answers { try eq(itemResultAnswers(requestJson: js(c["request"]!), resultJson: session(c["result"]!)), c["answers"] as! Bool, s(c["name"])) }
            let changes = a(items["activity_changed"]).map(o)
            try eq(changes.count, 3)
            for c in changes {
                let changed = try activityChangedRead(messageJson: js(c["message"]!))
                try eq(changed.id, s(dataOf(c)["id"]), s(c["name"]))
                try eq(canon(entryObject(changed.entry)), canon(dataOf(c)["entry"]!), s(c["name"]))
            }
            let changesRefused = a(items["activity_changed_refused"]).map(o)
            try eq(changesRefused.count, 8)
            for c in changesRefused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try activityChangedRead(messageJson: js(c["message"]!)) } }
            // The typed sends: a connection that isn't attached refuses each
            // (`request`); the bindings' Rust tests send them to a host.
            let conn = try ClientConnection(hostId: "host-a", identity: ClientIdentity(kind: .native, deviceId: "dev-phone", keyId: "dev-phone/auth", grantJson: nil), needBefore: nil)
            let task = s(dataOf(asked[0])["task_id"])
            let decision = s(dataOf(asked[0])["request_id"])
            try throwsCode("request") { _ = try conn.sendWorkResume(taskId: task, requestId: decision, nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendWorkDone(taskId: task, requestId: decision, nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendActivityList(groupId: nil, after: 0, nowMs: 1000) }
        }
        check("items: work_cancel, work_query, message_query and work_interrupt, answered with the one status shape (§4.2, §10)") {
            func session(_ data: Any) -> String { js(["type": "session", "data": data] as [String: Any]) }
            func dataOf(_ c: [String: Any]) -> [String: Any] { o(o(c["message"])["data"]) }
            func asks(_ c: [String: Any]) -> [String: Any] { o(o(c["request"])["data"]) }
            func answered(_ c: [String: Any]) -> [String: Any] { (o(o(c["result"])["result"])["item"] as? [String: Any]) ?? [:] }
            // Each of the four with the feature a host lists to serve it.
            let features = ["work_cancel": "host.work", "work_query": "host.work", "message_query": "host.messages", "work_interrupt": "host.work"]
            let four = a(items["requests"]).map(o).filter { features[s(dataOf($0)["op"])] != nil }
            try eq(four.count, 6)
            for c in four { try eq(s(c["feature"]), features[s(dataOf(c)["op"])]!, s(c["name"])) }
            try eq(four.filter { s(dataOf($0)["op"]) == "work_cancel" }.count, 2, "a cancel of a task, and one of a message")
            // An interrupt's rollback goes only to a host listing
            // host.interrupt_rollback too.
            let rollback = four.filter(asksRollback)
            try eq(rollback.count, 1)
            try eq(s(dataOf(rollback[0])["op"]), "work_interrupt")
            let asked = js(rollback[0]["message"]!)
            try eq(itemRequestAvailable(messageJson: asked, features: ["host.work", "host.interrupt_rollback"]), true)
            try eq(itemRequestAvailable(messageJson: asked, features: ["host.work"]), false)
            try eq(itemRequestAvailable(messageJson: asked, features: ["host.interrupt_rollback"]), false)
            try eq(itemRequestAvailable(messageJson: asked, features: ["host.reply", "host.interrupt_rollback"]), false)
            // The answers: the status of the item the request names.
            let answers = a(items["answers"]).map(o).filter { features[s(asks($0)["op"])] != nil }
            try eq(answers.count, 22)
            try eq(answers.filter { $0["answers"] as! Bool }.count, 12)
            for c in answers {
                try eq(itemResultAnswers(requestJson: js(c["request"]!), resultJson: session(c["result"]!)), c["answers"] as! Bool, s(c["name"]))
                if !(c["answers"] as! Bool) { continue }
                guard case let .item(item) = try itemResultRead(messageJson: session(c["result"]!)).result else { throw Failure(description: "\(s(c["name"])): no item") }
                let d = asks(c)
                try eq(item.id, s(d["op"]) == "message_query" ? s(d["message_id"]) : s(d["task_id"]), s(c["name"]))
            }
            // A cancel names a task or a message; only a message's query
            // brings a message's content.
            let content = answers.filter { answered($0)["text"] != nil }
            try eq(content.map { "\(s(asks($0)["op"])) \($0["answers"] as! Bool)" }, ["message_query true", "work_cancel false"])
            try eq(answers.contains { ($0["answers"] as! Bool) && s(asks($0)["op"]) == "work_cancel" && s(answered($0)["kind"]) == "message" }, true)
            // The typed sends: a connection that isn't attached refuses each
            // (`request`); the bindings' Rust tests send them to a host.
            let conn = try ClientConnection(hostId: "host-a", identity: ClientIdentity(kind: .native, deviceId: "dev-phone", keyId: "dev-phone/auth", grantJson: nil), needBefore: nil)
            let task = s(dataOf(rollback[0])["task_id"])
            let message = s(dataOf(four.first { s(dataOf($0)["op"]) == "message_query" }!)["message_id"])
            let rollbackTask = s(o(dataOf(rollback[0])["rollback"])["task_id"])
            try throwsCode("request") { _ = try conn.sendWorkCancel(itemId: task, nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendWorkQuery(taskId: task, nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendMessageQuery(messageId: message, nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendWorkInterrupt(taskId: task, rollbackTaskId: nil, nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendWorkInterrupt(taskId: task, rollbackTaskId: rollbackTask, nowMs: 1000) }
        }

        // Schedules (designs/messages-and-tasks.md §16) over
        // designs/protocol/fixtures/host-work/schedules-v1.json: a schedule
        // and its runs as an app reads them, the four requests
        // (schedule_list, schedule_get, schedule_put and schedule_act) with
        // their results, and schedule_changed. Refusals are the items'.
        let schedules = try loadWork("schedules-v1")
        // What was read, written again as the vectors write it. A due run's
        // reason is its name in words.
        func words(_ name: String) -> String { snake(name).replacingOccurrences(of: "_", with: " ") }
        func dueRunObject(_ r: ScheduleDueRun) -> [String: Any] {
            ["due_at": NSNumber(value: r.dueAt), "reason": words(String(describing: r.reason))]
        }
        func runObject(_ r: ScheduleRun) -> [String: Any] {
            var out: [String: Any] = [
                "task_id": r.taskId, "due_at": NSNumber(value: r.dueAt),
                "status": itemStatusInfo(status: r.status).name, "at": NSNumber(value: r.at),
            ]
            if let reason = r.reason { out["reason"] = reason.text }
            if let answer = r.answer { out["answer"] = answer }
            return out
        }
        func scheduleObject(_ r: ScheduleInfo) -> [String: Any] {
            var out: [String: Any] = [:]
            out["schedule_id"] = r.scheduleId
            out["rev"] = NSNumber(value: r.rev)
            out["sender"] = r.sender
            var agent: [String: Any] = ["provider": r.agent.provider, "cwd_label": r.agent.cwdLabel]
            if let session = r.agent.session { agent["session"] = ["session_id": session.sessionId, "process_gen": session.processGen] }
            out["agent"] = agent
            out["text"] = r.text
            out["every_ms"] = NSNumber(value: r.everyMs)
            out["length_ms"] = NSNumber(value: r.lengthMs)
            out["run_ms"] = NSNumber(value: r.runMs)
            out["starts_at"] = NSNumber(value: r.startsAt)
            out["ends_at"] = NSNumber(value: r.endsAt)
            switch r.state {
            case .active:
                out["state"] = "active"
            case let .paused(reason):
                out["state"] = "paused"
                out["reason"] = words(String(describing: reason))
            case let .ended(at, by):
                out["state"] = "ended"
                var ended: [String: Any] = ["at": NSNumber(value: at)]
                switch by {
                case .time:
                    ended["by"] = "time"
                case let .member(deviceId):
                    ended["by"] = "member:\(deviceId)"
                }
                out["ended"] = ended
            }
            out["asks_renewal"] = r.asksRenewal
            out["may_renew"] = r.mayRenew
            if let at = r.nextAt { out["next_at"] = NSNumber(value: at) }
            if let run = r.waits { out["waits"] = dueRunObject(run) }
            out["done"] = NSNumber(value: r.done)
            out["failed"] = NSNumber(value: r.failed)
            out["missed"] = NSNumber(value: r.missed)
            out["failures"] = NSNumber(value: r.failures)
            if let run = r.last { out["last"] = runObject(run) }
            if let run = r.lastMissed { out["last_missed"] = dueRunObject(run) }
            return out
        }
        check("schedules: each reads as the vectors say, and what one may hold (§16.6, §16.7)") {
            let read = a(schedules["schedules"]).map(o)
            try eq(read.count, 17)
            for c in read { try eq(canon(scheduleObject(try scheduleRead(scheduleJson: js(c["schedule"]!)))), canon(c["schedule"]!), s(c["name"])) }
            let refused = a(schedules["schedules_refused"]).map(o)
            try eq(refused.count, 82)
            for c in refused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try scheduleRead(scheduleJson: js(c["schedule"]!)) } }
            try throwsCode("not_strict_json") { _ = try scheduleRead(scheduleJson: "{\"rev\":1,\"rev\":2}") }
            let hour: UInt64 = 3_600_000
            let day: UInt64 = 86_400_000
            let limits = ScheduleLimits(
                everyMinMs: hour, everyMaxMs: 30 * day, lengthMinMs: day, lengthMaxMs: 90 * day, runMinMs: 60_000, runMaxMs: day,
                startAheadMaxMs: 30 * day, textBytes: 17_408, schedules: 20
            )
            try eq(scheduleLimits(), limits, "limits")
            for text in ["Run the tests.\n\tAll of them.", String(repeating: "x", count: 17_408)] { try eq(scheduleTextOk(text: text), true, String(text.prefix(20))) }
            for text in ["", " \n", "a\rb", String(repeating: "x", count: 17_409)] { try eq(scheduleTextOk(text: text), false, String(text.prefix(20))) }
        }
        check("schedules: the four requests (§16.5)") {
            func dataOf(_ c: [String: Any]) -> [String: Any] { o(o(c["message"])["data"]) }
            let asked = a(schedules["requests"]).map(o)
            try eq(asked.count, 13)
            for c in asked {
                let message = js(c["message"]!)
                try itemRequestCheck(messageJson: message)
                try eq(itemRequestAvailable(messageJson: message, features: [s(c["feature"])]), true, s(c["name"]))
            }
            let askedRefused = a(schedules["requests_refused"]).map(o)
            try eq(askedRefused.count, 58)
            for c in askedRefused {
                let message = js(c["message"]!)
                try refusedFor(s(c["why"]), s(c["name"])) { try itemRequestCheck(messageJson: message) }
                try eq(itemRequestAvailable(messageJson: message, features: ["host.schedules"]), false, s(c["name"]))
            }
            let gates = a(schedules["gates"]).map(o)
            try eq(gates.count, 8)
            for g in gates {
                guard let request = asked.first(where: { s(dataOf($0)["op"]) == s(g["request"]) }) else { throw Failure(description: "\(s(g["request"])): no request") }
                try eq(itemRequestAvailable(messageJson: js(request["message"]!), features: a(g["features"]).map(s)), g["available"] as! Bool, js(g))
            }
            // The typed sends: a connection that isn't attached refuses each
            // (`request`); the bindings' Rust tests send them to a host.
            let conn = try ClientConnection(hostId: "host-a", identity: ClientIdentity(kind: .native, deviceId: "dev-phone", keyId: "dev-phone/auth", grantJson: nil), needBefore: nil)
            guard let first = asked.first(where: { s(dataOf($0)["op"]) == "schedule_put" }) else { throw Failure(description: "no schedule_put") }
            let put = dataOf(first)
            let id = s(put["schedule_id"])
            let requestId = s(put["request_id"])
            let times = o(put["timing"])
            let live = o(put["session"])
            let timing = ScheduleTiming(everyMs: u(times["every_ms"]), lengthMs: u(times["length_ms"]), firstAt: u(times["first_at"]))
            let session = ScheduleSession(sessionId: s(live["session_id"]), processGen: s(live["process_gen"]))
            func sendPut(_ rev: UInt64, _ timing: ScheduleTiming?, _ session: ScheduleSession?) throws {
                _ = try conn.sendSchedulePut(
                    scheduleId: id, requestId: requestId, rev: rev, text: s(put["text"]), runMs: u(put["run_ms"]),
                    timing: timing, session: session, nowMs: 1000
                )
            }
            try throwsCode("request") { _ = try conn.sendScheduleList(nowMs: 1000) }
            try throwsCode("request") { _ = try conn.sendScheduleGet(scheduleId: id, nowMs: 1000) }
            try throwsCode("request") { try sendPut(0, timing, session) }
            try throwsCode("request") { try sendPut(1, nil, nil) }
            let acts: [ScheduleAct] = [.pause, .resume, .renew, .letEnd, .end]
            for act in acts {
                try throwsCode("request") { _ = try conn.sendScheduleAct(scheduleId: id, requestId: requestId, rev: 1, act: act, nowMs: 1000) }
            }
        }
        check("schedules: the requests' results and schedule_changed (§16.5)") {
            func session(_ data: Any) -> String { js(["type": "session", "data": data] as [String: Any]) }
            let results = a(schedules["results"]).map(o)
            try eq(results.count, 8)
            var details = 0
            for c in results {
                let result = o(c["result"])
                let read = try itemResultRead(messageJson: session(result))
                try eq(read.re, s(result["re"]), s(c["name"]))
                var body: [String: Any] = [:]
                switch read.result {
                case let .schedules(list):
                    body = ["kind": "schedules", "schedules": list.map { scheduleObject($0) }]
                case let .schedule(schedule, detail):
                    body = ["kind": "schedule", "schedule": scheduleObject(schedule)]
                    if let detail = detail {
                        details += 1
                        body["text"] = detail.text
                        body["runs"] = detail.runs.map { runObject($0) }
                    }
                default:
                    throw Failure(description: "\(s(c["name"])): no schedule's result")
                }
                try eq(canon(body), canon(result["result"]!), s(c["name"]))
            }
            try eq(details, 2, "a get's answers")
            let resultsRefused = a(schedules["results_refused"]).map(o)
            try eq(resultsRefused.count, 33)
            for c in resultsRefused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try itemResultRead(messageJson: session(c["result"]!)) } }
            let answers = a(schedules["answers"]).map(o)
            try eq(answers.count, 22)
            for c in answers { try eq(itemResultAnswers(requestJson: js(c["request"]!), resultJson: session(c["result"]!)), c["answers"] as! Bool, s(c["name"])) }
            let changes = a(schedules["schedule_changed"]).map(o)
            try eq(changes.count, 5)
            for c in changes {
                let data = o(o(c["message"])["data"])
                let changed = try scheduleChangedRead(messageJson: js(c["message"]!))
                try eq(changed.id, s(data["id"]), s(c["name"]))
                try eq(canon(scheduleObject(changed.schedule)), canon(data["schedule"]!), s(c["name"]))
            }
            let changesRefused = a(schedules["schedule_changed_refused"]).map(o)
            try eq(changesRefused.count, 7)
            for c in changesRefused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try scheduleChangedRead(messageJson: js(c["message"]!)) } }
        }

        // Session descriptors (session-v1 §4) over
        // designs/protocol/fixtures/session/descriptors-v1.json: each
        // descriptor refused (nil), or read with its optional fields as the
        // case says (model, models, signIn and lastMessage,
        // session.last_message): a value the core doesn't know reads as
        // absent, never a refused descriptor; groupId (groups.md §4) in
        // another form than a UUID v4 refuses it.
        let descriptors = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("session").appendingPathComponent("descriptors-v1.json"))))
        check("session descriptors: each read as the vectors say") {
            let cases = a(descriptors["cases"]).map(o)
            try eq(cases.count, 56)
            for c in cases {
                let name = s(c["name"])
                let text: String
                if let raw = c["raw"] as? String {
                    text = raw
                } else {
                    var d = o(descriptors["base"])
                    for (k, v) in o(c["set"]) { d[k] = v }
                    for k in (c["unset"] as? [Any]) ?? [] { d.removeValue(forKey: s(k)) }
                    text = js(d)
                }
                let info = sessionDescriptorRead(descriptorJson: text)
                if c["valid"] as? Bool != true {
                    try eq(info == nil, true, "\(name): refused")
                    continue
                }
                guard let info = info else { throw Failure(description: "\(name): refused") }
                let read = o(c["read"])
                try eq(info.model, read["model"] as? String, "\(name): model")
                try eq(info.models, a(read["models"]).map(s), "\(name): models")
                try eq(info.signIn, read["sign_in"] as? String, "\(name): sign_in")
                if let last = read["last_message"] as? [String: Any] {
                    try eq(info.lastMessage, LastMessageInfo(messageId: s(last["message_id"]), role: s(last["role"]),
                        at: u(last["at"]), preview: s(last["preview"])), "\(name): last_message")
                } else {
                    try eq(info.lastMessage, nil as LastMessageInfo?, "\(name): last_message")
                }
                try eq(info.groupId, read["group_id"] as? String, "\(name): group_id")
            }
        }

        // Files in chat over designs/protocol/fixtures/session/files-v1.json
        // (session-v1 §6 "Files"): the limits, the field each described file
        // breaks (none for one that may be sent), and the name each disk
        // name is sent under.
        let chatFiles = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("session").appendingPathComponent("files-v1.json"))))
        check("files in chat: limits, checks and names as the vectors say") {
            let limits = o(chatFiles["limits"])
            try eq(chatFileLimits(), ChatFileLimits(fileBytes: u(limits["file_bytes"]), files: UInt32(u(limits["files"])),
                pieceBytes: UInt32(u(limits["piece_bytes"]))), "limits")
            let files = a(chatFiles["files"]).map(o)
            try eq(files.count, 37)
            for c in files {
                let f = o(c["file"])
                let file = ChatFile(fileId: s(f["file_id"]), name: s(f["name"]), size: u(f["size"]), digest: s(f["digest"]),
                    mediaType: s(f["media_type"]))
                try eq(chatFileCheck(file: file), c["breaks"] as? String, s(c["name"]))
            }
            let names = a(chatFiles["names"]).map(o)
            try eq(names.count, 29)
            // Compared as UTF-8: Swift's String == would take a decomposed
            // name for its composed one.
            for c in names { try eq(utf8(chatFileName(name: s(c["disk"]))), utf8(s(c["sent"])), s(c["name"])) }
        }

        // Claude Code's questions and plans over designs/protocol/fixtures/
        // session/approvals-v1.json (session-v1 §6a): each approval_request
        // read, or refused with why (null: any reason), and each answer
        // against its question.
        let cards = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("session").appendingPathComponent("approvals-v1.json"))))
        func questionOf(_ q: [String: Any]) -> ApprovalQuestion {
            ApprovalQuestion(header: s(q["header"]), question: s(q["question"]), multiSelect: q["multi_select"] as! Bool,
                options: a(q["options"]).map(o).map { ApprovalOption(label: s($0["label"]), description: s($0["description"])) })
        }
        check("approval cards: questions and plans read and refused as the vectors say") {
            let read = a(cards["read"]).map(o)
            try eq(read.count, 12)
            for c in read {
                let d = o(o(c["message"])["data"])
                let rules = a(d["always_rules"]).map(o)
                let want = ApprovalRequest(approvalId: s(d["approval_id"]), sessionId: s(d["session_id"]),
                    processGen: s(d["process_gen"]), tool: s(d["tool"]), summary: s(d["summary"]),
                    createdAt: (d["created_at"] as! NSNumber).uint64Value,
                    alwaysRules: rules.map { ApprovalRule(ruleId: s($0["rule_id"]), label: s($0["label"]), scope: s($0["scope"])) },
                    questions: (d["questions"] as? [Any])?.map { questionOf(o($0)) }, plan: d["plan"] as? String)
                try eq(approvalRequestRead(messageJson: js(c["message"]!)), want, s(c["name"]))
            }
            let refused = a(cards["refused"]).map(o)
            try eq(refused.count, 33)
            for c in refused {
                let message = js(c["message"]!)
                if let why = c["why"] as? String {
                    try refusedFor(why, s(c["name"])) { _ = try approvalRequestRead(messageJson: message) }
                } else {
                    try throwsCode("malformed") { _ = try approvalRequestRead(messageJson: message) }
                }
            }
            let alone = js(o(read[0]["message"])["data"]!)
            try refusedFor("not a session message", "its data alone") { _ = try approvalRequestRead(messageJson: alone) }
        }
        check("an answer to a question: what keeps it from being sent") {
            let names: [String: QuestionAnswerProblem] = ["unknown_option": .unknownOption, "nothing": .nothing,
                "text_empty": .textEmpty, "text_too_long": .textTooLong, "text_character": .textCharacter,
                "too_many": .tooMany]
            let problems = a(cards["problems"]).map(o)
            try eq(problems.count, 25)
            for c in problems {
                let given = o(c["answer"])
                let answer = QuestionAnswer(options: a(given["options"]).map { ($0 as! NSNumber).uint32Value },
                    text: given["text"] as? String)
                let want = (c["problem"] as? String).map { names[$0]! }
                try eq(questionAnswerProblem(question: questionOf(o(c["question"])), answer: answer), want, s(c["name"]))
            }
        }

        // What is used of a host's machine over designs/protocol/fixtures/
        // session/load-v1.json (session-v1 R9.18): each `load` read number by
        // number (nil: not known), or refused with why.
        let loads = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("session").appendingPathComponent("load-v1.json"))))
        check("a host's load: read and refused as the vectors say") {
            func percent(_ v: Any?) -> UInt8? { (v as? NSNumber)?.uint8Value }
            func dataOf(_ c: [String: Any]) -> [String: Any] { o(o(c["message"])["data"]) }
            let read = a(loads["read"]).map(o)
            try eq(read.count, 5)
            for c in read {
                let data = dataOf(c)
                let want = MachineLoad(cpu: percent(data["cpu"]), cpuLong: data["cpu_long"] as! Bool,
                    memory: percent(data["memory"]), disks: o(data["disks"]).compactMapValues { percent($0) })
                try eq(loadRead(messageJson: js(c["message"]!)), want, s(c["name"]))
            }
            let refused = a(loads["refused"]).map(o)
            try eq(refused.count, 25)
            for c in refused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try loadRead(messageJson: js(c["message"]!)) } }
            try refusedFor("not a session message", "its data alone") { _ = try loadRead(messageJson: js(dataOf(read[0]))) }
            try throwsCode("not_strict_json") { _ = try loadRead(messageJson: "not json") }
        }

        // A host's identity over designs/protocol/fixtures/session/
        // identity-v1.json (designs/atem-identity.md, owner decision
        // 2026-12-16): each atem_id's verdict (ASCII only) and each display
        // name's check (any script; NFC, trimmed, 1-64 scalar values, no
        // control, format, separator or private-use character, but ZWJ,
        // ZWNJ and the tag characters where they belong).
        let identity = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("session").appendingPathComponent("identity-v1.json"))))
        check("identity: atem_id and display_name as the vectors say") {
            let ids = a(identity["atem_id"]).map(o)
            try eq(ids.count, 18)
            for c in ids {
                try eq(atemIdOk(id: s(c["id"])), c["valid"] as? Bool == true, s(c["name"]))
            }
            let names = a(identity["display_name"]).map(o)
            try eq(names.count, 78)
            // Compared scalar by scalar: Swift's String == is canonical
            // equivalence, which would hide the NFC step.
            func scalars(_ t: String?) -> [UInt32]? { t.map { $0.unicodeScalars.map { $0.value } } }
            for c in names {
                let name = s(c["name"])
                let input = s(c["input"])
                let r = displayNameCheck(input: input)
                try eq(scalars(r.displayName), scalars(c["display_name"] as? String), "\(name): name")
                try eq(r.refused, c["refused"] as? String, "\(name): refusal")
                try eq(r.at, c["at"] as? String, "\(name): character")
                try eq(r.reason != nil, r.refused != nil, "\(name): reason")
                try eq(scalars(r.displayName) == scalars(input), c["wire"] as? Bool == true, "\(name): as it travels")
            }
        }

        // Account Credentials over designs/protocol/fixtures/credentials/
        // credentials-v1.json (designs/credentials.md; e2e-encryption "Test
        // vectors (build step 5)"), with credentials/device-list-v1.json, its
        // inputs.device_list signed: the four scopes and the references, a
        // sealed value of each kind, the list of names, the agent tools and
        // the MCP servers, the c1. seals, the four statements built and
        // verified against that log, the grants' seals, every refusal (class and reason), the cap, the
        // whole reads, the floor, the base-URL and key rules, a manager's
        // CredStatementRequest and synchronous signer, a whole commit
        // through CredCommit (byte for byte, and which confirmation it
        // asks), a commit's keys granted to hosts, and who holds which key.
        // CryptoKit's signatures are randomized, so they are checked to
        // verify (the RFC 6979 ones are the vectors').
        let credDir = dir.appendingPathComponent("credentials")
        let cred = o(try decodeVectors(Data(contentsOf: credDir.appendingPathComponent("credentials-v1.json"))))
        let credList = o(try decodeVectors(Data(contentsOf: credDir.appendingPathComponent("device-list-v1.json"))))
        let credInputs = o(cred["inputs"])
        let credDerived = o(cred["derived"])
        func credLog() throws -> MembershipLog {
            let n = o(credList["now"])
            return try MembershipLog.verify(accountId: s(credList["account_id"]), genesisHash: s(credList["genesis_hash"]),
                entries: a(credList["entries"]).map { js($0) }, now: HostClock(wallMs: u(n["wall_ms"]), monoMs: u(n["mono_ms"]), bootId: s(n["boot_id"])))
        }
        let credIndex = unhex(s(credInputs["index_key"]))
        let credAccount = s(credInputs["account"])
        let credSigner = s(credInputs["signer"])
        let credDevice = CredDevice(deviceId: s(credInputs["device_id"]), devicePub: unhex(s(credDerived["device_pub"])))
        func credScope(_ scope: String) -> String { s(credDerived["scope_hmac_\(scope)"]) }
        func credKind(_ k: String) -> CredStatementKind {
            switch k {
            case "row": return .row
            case "manifest": return .manifest
            case "directory": return .directory
            default: return .grant
            }
        }
        func credSigned(_ v: Any?) -> CredSigned { CredSigned(statement: unhex(s(o(v)["statement"])), signature: unhex(s(o(v)["signature"]))) }
        func credFloor(_ v: Any?) -> CredFloor { CredFloor(counter: u(o(v)["counter"]), hash: o(v)["hash"] as? String) }
        func credRefusal(_ f: () throws -> Void) throws -> (String, String) {
            do {
                try f()
            } catch let e as AtemError {
                if case let .Credential(code, detail) = e { return (code, detail) }
                throw Failure(description: "not a credential refusal: \(e)")
            }
            throw Failure(description: "expected a credential refusal")
        }
        // The vectors' shapes as the records an app passes: a scope
        // `{scope, id?}`, a content `{kind, …}`, a names list, a key
        // `{kid, key}`.
        let credGlobal = CredScope(kind: .global, id: nil)
        func credScopeKind(_ k: String) -> CredScopeKind? {
            switch k {
            case "global": return .global
            case "host": return .host
            case "group": return .group
            case "repo": return .repo
            default: return nil
            }
        }
        func credScopeOf(_ v: Any?) -> CredScope { CredScope(kind: credScopeKind(s(o(v)["scope"]))!, id: o(v)["id"] as? String) }
        func credScopesOf(_ v: Any?) -> [CredScope] { a(v).map { credScopeOf($0) } }
        func credScopeNamed(_ kind: String) -> CredScope {
            let ids = ["host": "host_id", "group": "group_id", "repo": "repo_key"]
            return CredScope(kind: credScopeKind(kind)!, id: ids[kind].map { s(credInputs[$0]) })
        }
        func credStrings(_ v: Any?) -> [String] { (v as? [Any] ?? []).map { s($0) } }
        func credListOf(_ v: Any?) -> CredNamesList {
            let j = o(v)
            let entries: [CredListEntry] = a(j["entries"]).map(o).map {
                CredListEntry(reference: s($0["ref"]), service: $0["service"] as? String, description: s($0["description"]), scopes: credScopesOf($0["scopes"]))
            }
            let defaults: [CredListDefault] = a(j["defaults"]).map(o).map {
                CredListDefault(service: s($0["service"]), reference: s($0["ref"]), groupId: $0["group_id"] as? String)
            }
            return CredNamesList(entries: entries, defaults: defaults)
        }
        func credToolsOf(_ v: Any?) -> CredAgentTools {
            func entries(_ part: String) -> [CredToolsEntry] {
                a(o(v)[part]).map(o).map {
                    CredToolsEntry(id: s($0["id"]), on: $0["on"] as! Bool, scopes: credScopesOf($0["scopes"]),
                        name: $0["name"] as? String, command: $0["command"] as? String, text: $0["text"] as? String)
                }
            }
            return CredAgentTools(tools: entries("tools"), rules: entries("rules"))
        }
        func credFieldsOf(_ v: Any?) -> [CredField] {
            let fields: [CredField] = o(v).map { CredField(name: $0.key, value: s($0.value)) }
            return fields.sorted { $0.name.utf8.lexicographicallyPrecedes($1.name.utf8) }
        }
        func credContentOf(_ v: Any?) -> CredContent {
            let j = o(v)
            let sessions = credStrings(j["sessions"])
            switch s(j["kind"]) {
            case "value": return .value(value: s(j["value"]), sessions: sessions)
            case "connection": return .connection(publicFields: credFieldsOf(j["public"]), secretFields: credFieldsOf(j["secret"]), sessions: sessions)
            case "names": return .names(list: credListOf(j))
            default: return .tools(tools: credToolsOf(j))
            }
        }
        func credKeyOf(_ v: Any?) -> CredKey { CredKey(kid: s(o(v)["kid"]), key: unhex(s(o(v)["key"]))) }
        let credStartFloor = CredFloor(counter: 0, hash: nil)
        // The binding a sealed row of the vectors is under.
        func credRowBinding(_ r: [String: Any]) throws -> CredTextBinding {
            let scopeHmac = try credScopeHmac(indexKey: credIndex, scope: credScopeOf(r["scope"]))
            let nameHmac = try credNameHmac(indexKey: credIndex, scopeHmac: scopeHmac, reference: s(r["ref"]))
            try eq(nameHmac, s(r["name_hmac"]), s(r["ref"]))
            return CredTextBinding(account: credAccount, scopeHmac: scopeHmac, kid: s(r["kid"]), nameHmac: nameHmac, version: u(r["version"]))
        }
        #if canImport(CryptoKit)
        // The device list's keys as the app's provider.
        func credManagers() throws -> CryptoKitKeys {
            let managers = CryptoKitKeys()
            for mem in a(credInputs["device_list"]).map(o) {
                if s(mem["alg"]) == "p256" { try managers.addP256(s(mem["device_id"]), secret: unhex(s(mem["secret"]))) }
                else { try managers.addEd25519(s(mem["device_id"]), seed: unhex(s(mem["secret"]))) }
            }
            return managers
        }
        #endif
        check("credentials: derivations, remotes and names") {
            for kind in ["global", "host", "group", "repo"] {
                try eq(try credScopeHmac(indexKey: credIndex, scope: credScopeNamed(kind)), credScope(kind), kind)
            }
            func repo(_ id: String) -> CredScope { CredScope(kind: .repo, id: id) }
            let remotes = o(cred["remotes"])
            for c in a(remotes["same_scope"]).map(o) {
                try eq(repoKeyOfRemote(url: s(c["remote"])), s(c["repo_key"]), s(c["remote"]))
                try eq(try credScopeHmac(indexKey: credIndex, scope: repo(s(c["repo_key"]))), s(c["scope_hmac"]), s(c["remote"]))
            }
            let label = s(o(remotes["label_is_never_hashed"])["label"])
            try eq(try credRefusal { _ = try credScopeHmac(indexKey: credIndex, scope: repo(label)) }.0, "malformed")
            for k in a(remotes["no_scope"]) {
                try eq(try credRefusal { _ = try credScopeHmac(indexKey: credIndex, scope: repo(s(k))) }.0, "malformed", s(k))
                // A `local:` key is no repo: the lookup has no repo scope.
                try eq(try credReadOrder(repoKey: s(k), groupId: nil, hostId: nil), [credGlobal], s(k))
            }
            let names = o(cred["names"])
            for n in a(names["valid"]) { try eq(credNameValid(name: s(n)), true, s(n)) }
            for n in a(names["invalid"]) { try eq(credNameValid(name: s(n)), false, s(n)) }
            let same = o(names["same_hmac"])
            try eq(s(same["scope"]), "repo")
            for sp in a(same["spellings"]) {
                try eq(try credNameHmac(indexKey: credIndex, scopeHmac: credScope("repo"), reference: s(sp)), s(same["name_hmac"]))
            }
            let per = o(names["per_scope"])
            for scope in ["global", "repo"] {
                try eq(try credNameHmac(indexKey: credIndex, scopeHmac: credScope(scope), reference: s(per["name"])), s(per[scope]), scope)
            }
            let services: [(String, Bool)] = [("Agora", true), ("Fish Audio", true), ("", false), (" Agora", false), ("Agora:", false)]
            for (service, valid) in services { try eq(credServiceValid(service: service), valid, service) }
        }
        check("credentials: the four scopes, the lookup's order and the references") {
            // A scope takes its own id. The two kinds this typed binding
            // can't write are no scope at all.
            let scopes = o(cred["scopes"])
            let invalid = a(scopes["invalid"]).map(o)
            try eq(invalid.count, 21)
            var typed = 0
            for c in invalid {
                guard let kind = credScopeKind(s(c["scope"])) else { continue }
                typed += 1
                let scope = CredScope(kind: kind, id: c["id"] as? String)
                try eq(try credRefusal { _ = try credScopeHmac(indexKey: credIndex, scope: scope) }.0, "malformed", js(c))
            }
            try eq(typed, 19)
            let order = a(scopes["order"]).map(o)
            try eq(order.count, 6)
            for c in order {
                try eq(try credReadOrder(repoKey: c["repo"] as? String, groupId: c["group"] as? String, hostId: c["host"] as? String),
                    credScopesOf(c["order"]), js(c))
            }
            try eq(try credRefusal { _ = try credReadOrder(repoKey: nil, groupId: "not-a-uuid", hostId: nil) }.0, "malformed")
            let repo = credScope("repo")
            let r = o(cred["references"])
            let valid = a(r["valid"]).map(o)
            try eq(valid.count, 18)
            for c in valid {
                let kind: CredRefKind
                switch s(c["kind"]) {
                case "value": kind = .value
                case "connection": kind = .connection
                case "names": kind = .names
                default: kind = .tools
                }
                try eq(try credReference(reference: s(c["ref"])), CredReference(kind: kind, service: c["service"] as? String, key: s(c["lower"])), s(c["ref"]))
                try eq(try credNameHmac(indexKey: credIndex, scopeHmac: repo, reference: s(c["ref"])), s(c["name_hmac"]), s(c["ref"]))
            }
            let bad = a(r["invalid"]).map(o)
            try eq(bad.count, 21)
            for c in bad {
                let parsed = try credRefusal { _ = try credReference(reference: s(c["ref"])) }
                try eq(parsed.0, "malformed", js(c))
                try eq(parsed.1, s(c["reason"]), js(c))
                let hashed = try credRefusal { _ = try credNameHmac(indexKey: credIndex, scopeHmac: repo, reference: s(c["ref"])) }
                try eq(hashed.0, "malformed", js(c))
                try eq(hashed.1, s(c["reason"]), js(c))
            }
            let same = o(r["same_hmac"])
            for sp in a(same["spellings"]) {
                try eq(try credNameHmac(indexKey: credIndex, scopeHmac: repo, reference: s(sp)), s(same["name_hmac"]), s(sp))
            }
            let apart = o(r["not_the_same"])
            let apartHmacs = a(apart["name_hmacs"])
            for (i, ref) in a(apart["refs"]).enumerated() {
                try eq(try credNameHmac(indexKey: credIndex, scopeHmac: repo, reference: s(ref)), s(apartHmacs[i]), s(ref))
            }
        }
        check("credentials: a sealed value of each kind, written and read strictly") {
            let sv = o(cred["sealed_values"])
            let valid = a(sv["valid"]).map(o)
            try eq(valid.count, 15)
            for c in valid {
                let content = credContentOf(c["content"])
                try eq(try credContentJson(reference: s(c["ref"]), scope: credScopeOf(c["scope"]), content: content), s(c["json"]), s(c["ref"]))
                try eq(try credContentParse(json: s(c["json"])), content, s(c["json"]))
            }
            let readsAs = a(sv["reads_as"]).map(o)
            try eq(readsAs.count, 5)
            for c in readsAs { try eq(try credContentParse(json: s(c["json"])), credContentOf(c["content"]), s(c["json"])) }
            let invalid = a(sv["invalid"]).map(o)
            try eq(invalid.count, 56)
            for c in invalid {
                let refused = try credRefusal { _ = try credContentParse(json: s(c["json"])) }
                try eq(refused.0, "malformed", s(c["json"]))
                try eq(refused.1, s(c["reason"]), s(c["json"]))
            }
            let refusedFor = a(sv["refused_for"]).map(o)
            try eq(refusedFor.count, 19)
            for c in refusedFor {
                let content = try credContentParse(json: s(c["json"]))
                let refused = try credRefusal { _ = try credContentJson(reference: s(c["ref"]), scope: credScopeOf(c["scope"]), content: content) }
                try eq(refused.0, "malformed", s(c["json"]))
                try eq(refused.1, s(c["reason"]), s(c["json"]))
            }
            // The bound is on the JSON as written.
            let bound = o(sv["bound"])
            let fit = Int(u(bound["value_bytes_that_fit"]))
            func value(_ bytes: Int) -> CredContent { .value(value: String(repeating: "x", count: bytes), sessions: []) }
            let atBound = try credContentJson(reference: "NAME", scope: credGlobal, content: value(fit))
            try eq(UInt64(atBound.utf8.count), u(bound["bytes"]))
            let over = try credRefusal { _ = try credContentJson(reference: "NAME", scope: credGlobal, content: value(fit + 1)) }
            try eq(over.0, "malformed")
            try eq(over.1, "a sealed value is at most 65,536 bytes")
        }
        check("credentials: the list of names") {
            let nl = o(cred["names_list"])
            func listJson(_ content: CredContent) throws -> String { try credContentJson(reference: "atem.names", scope: credGlobal, content: content) }
            let valid = a(nl["valid"]).map(o)
            try eq(valid.count, 3)
            for c in valid {
                let content = credContentOf(c["content"])
                try eq(try listJson(content), s(c["json"]))
                try eq(try credContentParse(json: s(c["json"])), content)
            }
            let invalid = a(nl["invalid"]).map(o)
            try eq(invalid.count, 48)
            for c in invalid {
                let refused = try credRefusal { _ = try credContentParse(json: s(c["json"])) }
                try eq(refused.0, "malformed", s(c["json"]))
                try eq(refused.1, s(c["reason"]), s(c["json"]))
            }
            // The counts' bounds.
            let bounds = a(nl["bounds"]).map(o)
            try eq(bounds.count, 4)
            func entry(_ reference: String) -> CredListEntry { CredListEntry(reference: reference, service: nil, description: "", scopes: [credGlobal]) }
            for c in bounds {
                let count = Int(u(c["count"]))
                let bounded: CredNamesList
                if s(c["what"]) == "entries" {
                    let entries: [CredListEntry] = (0..<count).map { entry(String(format: "N%04d", Int32($0))) }
                    bounded = CredNamesList(entries: entries, defaults: [])
                } else {
                    let defaults: [CredListDefault] = (0..<count).map {
                        CredListDefault(service: "Agora", reference: "Agora:dev", groupId: String(format: "%08x-0000-4000-8000-000000000000", UInt32($0)))
                    }
                    bounded = CredNamesList(entries: [entry("Agora:dev")], defaults: defaults)
                }
                let what = "\(s(c["what"])) \(count)"
                if let reason = c["reason"] as? String {
                    let refused = try credRefusal { _ = try credNamesHasName(list: bounded, word: "N0000") }
                    try eq(refused.0, "malformed", what)
                    try eq(refused.1, reason, what)
                } else {
                    let text = utf8(try listJson(.names(list: bounded)))
                    try eq(UInt64(text.count), u(c["bytes"]), what)
                    try eq(credStatementHash(statement: text), s(c["sha256"]), what)
                }
            }
            // What a service alone means, and which word is a named value.
            let lookup = o(nl["lookup"])
            guard case let .names(list) = try credContentParse(json: s(lookup["json"])) else { throw Failure(description: "a names list") }
            let alone = a(lookup["service_alone"]).map(o)
            try eq(alone.count, 9)
            for c in alone {
                let expect = CredServiceAlone(groupDefault: c["group_default"] as? String, defaultEverywhere: c["default"] as? String,
                    credentials: credStrings(c["credentials"]), only: c["only"] as? String)
                try eq(try credNamesServiceAlone(list: list, service: s(c["service"]), groupId: c["group_id"] as? String), expect, js(c))
            }
            let words = a(lookup["has_name"]).map(o)
            try eq(words.count, 9)
            for c in words { try eq(try credNamesHasName(list: list, word: s(c["word"])), (c["named_value"] as? Bool) == true, s(c["word"])) }
            // An entry is found by its reference in a scope it lists, and in no other.
            for e in list.entries {
                for scope in e.scopes { try eq(try credNamesEntry(list: list, reference: e.reference, scope: scope), e, e.reference) }
            }
            let elsewhere = CredScope(kind: .host, id: "host-elsewhere")
            try eq(try credNamesEntry(list: list, reference: list.entries[0].reference, scope: elsewhere), nil as CredListEntry?)
        }
        check("credentials: the agent tools") {
            let at = o(cred["agent_tools"])
            func kind(_ v: Any?) -> CredToolsKind { s(v) == "rule" ? .rule : .tool }
            let builtIn: [CredBuiltInTool] = a(at["built_in"]).map(o).map {
                CredBuiltInTool(id: s($0["id"]), kind: kind($0["kind"]), name: s($0["name"]), command: $0["command"] as? String,
                    text: $0["text"] as? String, on: $0["on"] as! Bool)
            }
            try eq(credToolsBuiltIn(), builtIn)
            func read(_ json: String) throws -> CredAgentTools {
                guard case let .tools(tools) = try credContentParse(json: json) else { throw Failure(description: "the agent tools") }
                return tools
            }
            let rows = a(at["rows"]).map(o)
            try eq(rows.count, 5)
            for c in rows {
                let json = s(c["json"])
                let row = try read(json)
                let effective: [CredShownTool] = a(c["effective"]).map(o).map {
                    CredShownTool(id: s($0["id"]), kind: kind($0["kind"]), builtIn: $0["built_in"] as! Bool, textChanged: $0["text_changed"] as! Bool,
                        on: $0["on"] as! Bool, scopes: credScopesOf($0["scopes"]), name: s($0["name"]), command: $0["command"] as? String,
                        text: $0["text"] as? String)
                }
                try eq(try credToolsEffective(tools: row), effective, json)
                try eq(UInt64(try credToolsTotal(tools: row)), u(c["bytes"]), json)
                try eq(credToolsCheck(tools: row), nil as CredToolsRefusal?, json)
                if row.tools.isEmpty && row.rules.isEmpty {
                    // No row says the same as an empty one.
                    try eq(try credToolsEffective(tools: nil), effective)
                    try eq(UInt64(try credToolsTotal(tools: nil)), u(c["bytes"]))
                }
            }
            let refusals = a(at["refused"]).map(o)
            try eq(refusals.count, 33)
            for c in refusals {
                let name = s(c["name"])
                let row = credToolsOf(try JSONSerialization.jsonObject(with: utf8(s(c["json"]))))
                guard let why = credToolsCheck(tools: row) else { throw Failure(description: "\(name): not refused") }
                try eq(snake(String(describing: why.code)), s(c["code"]), name)
                try eq(why.kind, kind(c["kind"]), name)
                try eq(why.index, (c["index"] as? NSNumber)?.uint32Value, name)
                let refusedFor: [() throws -> Void] = [
                    { _ = try read(s(c["json"])) }, { _ = try credToolsEffective(tools: row) }, { _ = try credToolsTotal(tools: row) },
                ]
                for f in refusedFor {
                    let refused = try credRefusal(f)
                    try eq(refused.0, "malformed", name)
                    try eq(refused.1, s(c["reason"]), name)
                }
            }
            // A scope only a record can hold is the entry's `scopes`.
            var moved = try read(s(rows[0]["json"]))
            moved.tools[0].scopes = [CredScope(kind: .global, id: "dev-1")]
            try eq(credToolsCheck(tools: moved), CredToolsRefusal(code: .scopes, kind: .tool, index: 0))
            // Over the limit a row is read, but not saved.
            let limited = a(o(at["limit"])["rows"]).map(o)
            try eq(limited.count, 2)
            for c in limited {
                let row = try read(s(c["json"]))
                try eq(UInt64(try credToolsTotal(tools: row)), u(c["bytes"]))
                try eq(credToolsCheck(tools: row).map { snake(String(describing: $0.code)) }, c["code"] as? String)
            }
            let invalid = a(at["invalid"]).map(o)
            try eq(invalid.count, 14)
            for c in invalid {
                let refused = try credRefusal { _ = try read(s(c["json"])) }
                try eq(refused.0, "malformed", s(c["json"]))
                try eq(refused.1, s(c["reason"]), s(c["json"]))
            }
        }
        check("credentials: MCP servers, and the settings pasted for one") {
            let ms = o(cred["mcp_servers"])
            for c in a(ms["agent_names"]).map(o) { try eq(credMcpAgentName(name: s(c["name"])), s(c["agent_name"]), s(c["name"])) }
            let valid = a(ms["valid"]).map(o)
            try eq(valid.count, 9)
            for c in valid {
                let why = credMcpCheck(name: "work", publicFields: credFieldsOf(c["public"]), secretFields: credFieldsOf(c["secret"]))
                try eq(why, nil as CredMcpRefusal?, js(c))
            }
            // A refusal is the case's code and member, or none as the case
            // has none.
            func told(_ why: CredMcpRefusal?, _ c: [String: Any], _ what: String) throws {
                try eq(why.map { snake(String(describing: $0.code)) }, c["code"] as? String, what)
                try eq(why?.member, c["member"] as? String, what)
            }
            let refusals = a(ms["refused"]).map(o)
            try eq(refusals.count, 54)
            for c in refusals {
                let why = credMcpCheck(name: s(c["name"]), publicFields: credFieldsOf(c["public"]), secretFields: credFieldsOf(c["secret"]))
                try told(why, c, js(c))
            }
            func byName(_ fields: [CredField]) -> [CredField] {
                fields.sorted { $0.name.utf8.lexicographicallyPrecedes($1.name.utf8) }
            }
            let addresses = a(ms["addresses"]).map(o)
            try eq(addresses.count, 12)
            for c in addresses {
                let split = credMcpSplitAddress(address: s(c["address"]))
                try eq(split.url, c["url"] as? String, js(c))
                try eq(split.query, c["query"] as? String, js(c))
                try told(split.refusal, c, js(c))
            }
            let pasted = a(ms["pasted"]).map(o)
            try eq(pasted.count, 24)
            for c in pasted {
                let text = s(c["text"])
                let got = credMcpReadPasted(text: text)
                try told(got.refusal, c, text)
                let servers = (c["servers"] as? [Any] ?? []).map(o)
                try eq(got.servers.map { $0.name }, servers.map { s($0["name"]) }, text)
                for (server, x) in zip(got.servers, servers) {
                    try told(server.refusal, x, text)
                    try eq(server.refusal?.name, x["in_member"] as? String, text)
                    try eq(server.nameRefusal.map { snake(String(describing: $0)) }, x["name_code"] as? String, text)
                    try eq(byName(server.publicFields), credFieldsOf(x["public"] ?? [String: Any]()), text)
                    try eq(byName(server.secretFields), credFieldsOf(x["secret"] ?? [String: Any]()), text)
                }
            }
            let long = credMcpReadPasted(text: "{\"a\":{\"command\":\"\(String(repeating: "x", count: 65536))\"}}")
            try eq(long, CredPasted(servers: [], refusal: CredMcpRefusal(code: .size, member: nil, name: nil)))
        }
        check("credentials: rows, c1. texts and their statements") {
            let log = try credLog()
            for r in a(cred["rows"]).map(o) {
                let scopeName = s(r["scope"])
                let sk = o(o(credInputs["scope_keys"])[scopeName])
                let binding = CredTextBinding(account: credAccount, scopeHmac: credScope(scopeName), kid: s(sk["kid"]),
                    nameHmac: s(r["name_hmac"]), version: u(r["version"]))
                let key = unhex(s(sk["key"]))
                let scope = credScopeNamed(scopeName)
                let name = s(r["name"])
                // The row's value is the sealed JSON of a named value.
                let content = CredContent.value(value: s(r["value"]), sessions: [])
                try eq(try credContentJson(reference: name, scope: scope, content: content), s(r["sealed"]))
                try eq(hex(try credAssociatedData(kind: .value, binding: binding)), s(r["value_aad"]))
                try eq(hex(try credAssociatedData(kind: .displayName, binding: binding)), s(r["name_aad"]))
                try eq(try credSealValueWithNonce(scopeKey: key, binding: binding, reference: name, scope: scope, content: content,
                    nonce: unhex(s(r["value_nonce"]))), s(r["value_c1"]))
                try eq(try credSealNameWithNonce(scopeKey: key, binding: binding, reference: name, nonce: unhex(s(r["name_nonce"]))), s(r["name_c1"]))
                try eq(credCtHash(text: s(r["value_c1"])), s(r["ct_hash"]))
                try eq(credCtHash(text: s(r["name_c1"])), s(r["name_ct_hash"]))
                try eq(try credOpenValue(scopeKey: key, binding: binding, reference: name, scope: scope, text: s(r["value_c1"])), content)
                try eq(try credOpenName(scopeKey: key, binding: binding, text: s(r["name_c1"])), name)
                try eq(try credRefusal { _ = try credOpenName(scopeKey: key, binding: binding, text: s(r["value_c1"])) }.0, "mismatch")
                let fresh = try credSealValue(scopeKey: key, binding: binding, reference: name, scope: scope, content: content)
                try eq(try credOpenValue(scopeKey: key, binding: binding, reference: name, scope: scope, text: fresh), content)
                let freshName = try credSealName(scopeKey: key, binding: binding, reference: name)
                try eq(try credOpenName(scopeKey: key, binding: binding, text: freshName), name)
                let row = CredStatement.row(row: CredRow(account: credAccount, signer: credSigner, scopeHmac: credScope(scopeName), kid: s(sk["kid"]),
                    nameHmac: s(r["name_hmac"]), version: u(r["version"]), ctHash: s(r["ct_hash"]), nameCtHash: s(r["name_ct_hash"])))
                let bytes = try credStatementEncode(statement: row)
                try eq(hex(bytes), s(r["statement"]))
                try eq(try credStatementParse(kind: .row, statement: bytes), row)
                try eq(try verifyCredStatement(log: log, kind: .row, statement: bytes, signature: unhex(s(r["signature"])), device: nil,
                    valueC1: s(r["value_c1"])), row)
            }
            // A connection, one for a session, the list of names and the
            // agent tools.
            let sealedRows = a(o(cred["sealed_values"])["rows"]).map(o)
            try eq(sealedRows.count, 4)
            for r in sealedRows {
                let key = unhex(s(r["key"]))
                let scope = credScopeOf(r["scope"])
                let binding = try credRowBinding(r)
                let content = credContentOf(r["content"])
                let reference = s(r["ref"])
                try eq(try credSealValueWithNonce(scopeKey: key, binding: binding, reference: reference, scope: scope, content: content,
                    nonce: unhex(s(r["value_nonce"]))), s(r["value_c1"]), reference)
                try eq(try credSealNameWithNonce(scopeKey: key, binding: binding, reference: reference, nonce: unhex(s(r["name_nonce"]))),
                    s(r["name_c1"]), reference)
                try eq(try credOpenValue(scopeKey: key, binding: binding, reference: reference, scope: scope, text: s(r["value_c1"])), content, reference)
                try eq(try credOpenName(scopeKey: key, binding: binding, text: s(r["name_c1"])), reference)
            }
            // A row whose value isn't a sealed value's JSON: an integrity failure.
            let bare = o(o(cred["sealed_values"])["not_sealed_json"])
            let bareBinding = try credRowBinding(bare)
            let refused = try credRefusal {
                _ = try credOpenValue(scopeKey: unhex(s(bare["key"])), binding: bareBinding, reference: s(bare["ref"]),
                    scope: credScopeOf(bare["scope"]), text: s(bare["value_c1"]))
            }
            try eq(refused.0, s(bare["class"]))
            try eq(refused.1, s(bare["reason"]))
            try eq(credRefusalExit(code: s(bare["class"])), UInt8(6))
        }
        check("credentials: manifests, the directory and grants") {
            let log = try credLog()
            for mf in a(cred["manifests"]).map(o) {
                let entries = a(mf["entries"]).map(o).reversed().map {
                    CredManifestEntry(nameHmac: s($0["name_hmac"]), version: u($0["version"]), ctHash: s($0["ct_hash"]))
                }
                let bytes = try credStatementEncode(statement: .manifest(manifest: CredManifest(account: credAccount, signer: credSigner,
                    scopeHmac: credScope(s(mf["scope"])), kid: s(mf["kid"]), counter: u(mf["counter"]), entries: entries)))
                try eq(hex(bytes), s(mf["statement"]))
                try eq(credStatementHash(statement: bytes), s(mf["manifest_hash"]))
                _ = try verifyCredStatement(log: log, kind: .manifest, statement: bytes, signature: unhex(s(mf["signature"])), device: nil, valueC1: nil)
            }
            let d = o(cred["directory"])
            let pins = a(d["entries"]).map(o).reversed().map {
                CredDirectoryPin(scopeHmac: s($0["scope_hmac"]), manifestCounter: u($0["manifest_counter"]), manifestHash: s($0["manifest_hash"]), kid: s($0["kid"]))
            }
            let dbytes = try credStatementEncode(statement: .directory(directory: CredDirectory(account: credAccount, signer: credSigner,
                counter: u(d["counter"]), indexKid: s(d["index_kid"]), entries: pins)))
            try eq(hex(dbytes), s(d["statement"]))
            _ = try verifyCredStatement(log: log, kind: .directory, statement: dbytes, signature: unhex(s(d["signature"])), device: nil, valueC1: nil)
            for g in a(cred["grants"]).map(o) {
                let grantType: CredGrantType = s(g["type"]) == "index" ? .index : .scope
                let scope: String? = s(g["scope_hmac"]).isEmpty ? nil : s(g["scope_hmac"])
                try eq(hex(try credGrantInfo(account: credAccount, grantType: grantType, device: credDevice, kid: s(g["kid"]), scopeHmac: scope)), s(g["info"]))
                let sealed = try credSealGrantWithIkm(account: credAccount, grantType: grantType, device: credDevice, kid: s(g["kid"]), scopeHmac: scope,
                    key: unhex(s(g["key"])), ikmE: unhex(s(g["ikm_e"])))
                try eq(hex(sealed.encappedKey), s(g["encapped_key"]))
                try eq(hex(sealed.ciphertext), s(g["ciphertext"]))
                try eq(sealed.sealedHash, s(g["sealed_hash"]))
                let grant = CredStatement.grant(grant: CredGrant(account: credAccount, signer: credSigner, grantType: grantType, deviceId: credDevice.deviceId,
                    devicePub: credDevice.devicePub, kid: s(g["kid"]), scopeHmac: scope, dirCounter: u(g["dir_counter"]), sealedHash: sealed.sealedHash))
                let bytes = try credStatementEncode(statement: grant)
                try eq(hex(bytes), s(g["statement"]))
                try eq(try verifyCredStatement(log: log, kind: .grant, statement: bytes, signature: unhex(s(g["signature"])), device: credDevice, valueC1: nil), grant)
            }
        }
        check("credentials: every refusal, its class and reason in the order, and the cap") {
            let log = try credLog()
            let refusals = a(cred["refusals"]).map(o)
            try eq(refusals.count, 44)
            for c in refusals {
                let value = (c["context"] as? [String: Any]).map { s($0["value_c1"]) }
                let (code, detail) = try credRefusal {
                    _ = try verifyCredStatement(log: log, kind: credKind(s(c["kind"])), statement: unhex(s(c["statement"])),
                        signature: unhex(s(c["signature"])), device: credDevice, valueC1: value)
                }
                let e = o(c["expect"])
                try eq(code, s(e["class"]), s(c["name"]))
                try eq(detail, s(e["reason"]), s(c["name"]))
                if let exit = e["exit"] { try eq(credRefusalExit(code: code).map { UInt64($0) }, u(exit), s(c["name"])) }
            }
            for c in a(cred["at_cap"]).map(o) {
                _ = try verifyCredStatement(log: log, kind: credKind(s(c["kind"])), statement: unhex(s(c["statement"])),
                    signature: unhex(s(c["signature"])), device: credDevice, valueC1: nil)
            }
            // A frozen (forked) list verifies and signs nothing (list_frozen, exit 5).
            let row = o(a(cred["rows"])[2])
            let frozen = try credLog()
            let n = o(credList["now"])
            _ = try frozen.extend(entries: [js(credList["fork"]!)], now: HostClock(wallMs: u(n["wall_ms"]), monoMs: u(n["mono_ms"]), bootId: s(n["boot_id"])))
            try eq(frozen.frozen() != nil, true, "the fork freezes the list")
            try eq(try credRefusal {
                _ = try verifyCredStatement(log: frozen, kind: .row, statement: unhex(s(row["statement"])), signature: unhex(s(row["signature"])),
                    device: nil, valueC1: nil)
            }.0, "list_frozen")
            try eq(credRefusalExit(code: "list_frozen"), UInt8(5))
            try eq(try credRefusal {
                _ = try CredStatementRequest(log: frozen, kind: .row, statement: unhex(s(row["statement"])), signer: "mgr-1", keyId: "mgr-1")
            }.0, "list_frozen")
            // A host, a removed host and the recovery key are never signers.
            guard case let .row(fields) = try credStatementParse(kind: .row, statement: unhex(s(row["statement"]))) else {
                throw Failure(description: "a row")
            }
            for signer in ["dev-1", "host-old", "recovery"] {
                var changed = fields
                changed.signer = signer
                let bytes = try credStatementEncode(statement: .row(row: changed))
                try eq(try credRefusal {
                    _ = try verifyCredStatement(log: log, kind: .row, statement: bytes, signature: Data(count: 64), device: nil, valueC1: nil)
                }.0, "signer_not_manager", signer)
            }
            // A grant is verified for this host's device; the Station's any-device check apart.
            let g = o(a(cred["grants"])[1])
            try eq(try credRefusal {
                _ = try verifyCredStatement(log: log, kind: .grant, statement: unhex(s(g["statement"])), signature: unhex(s(g["signature"])),
                    device: nil, valueC1: nil)
            }.0, "mismatch")
            try eq(try verifyCredGrantAnyDevice(log: log, statement: unhex(s(g["statement"])), signature: unhex(s(g["signature"]))).kid, s(g["kid"]))
        }
        check("credentials: whole reads and the floor") {
            let log = try credLog()
            let grants = a(cred["grants"]).map { credSigned($0) }
            let reads = a(cred["reads"]).map(o)
            try eq(reads.count, 15)
            for c in reads {
                let outcome = try credCheckRead(log: log, input: CredReadInput(device: credDevice, floor: credFloor(c["floor"]),
                    grants: a(c["grant_refs"]).map { grants[Int(u($0))] }, directory: credSigned(c["directory"]),
                    refetch: c["refetch"].map { credSigned($0) }, scopeHmac: s(c["scope_hmac"]), nameHmac: s(c["name_hmac"]),
                    manifest: credSigned(c["manifest"]), row: credSigned(c["row"]), valueC1: s(c["value_c1"]), nameC1: s(c["name_c1"])))
                let e = o(c["expect"])
                try eq(UInt64(outcome.exit), u(e["exit"]), s(c["case"]))
                try eq(outcome.code, e["class"] as? String, s(c["case"]))
                try eq(outcome.reason, e["reason"] as? String, s(c["case"]))
                try eq(outcome.floor, credFloor(e["floor_after"]), s(c["case"]))
            }
            let f = o(cred["floor"])
            var floor = credFloor(f["start"])
            for step in a(f["steps"]).map(o) {
                if let dc = step["grant_dir_counter"] {
                    floor = try credFloorAfterGrant(floor: floor, dirCounter: u(dc))
                } else if step["accepted"] as? Bool == true {
                    floor = try credFloorAcceptDirectory(floor: floor, counter: u(step["directory_counter"]), hashHex: s(step["directory_hash"]))
                } else {
                    let refused = try credRefusal {
                        _ = try credFloorAcceptDirectory(floor: floor, counter: u(step["directory_counter"]), hashHex: s(step["directory_hash"]))
                    }
                    try eq(refused.0, "mismatch")
                    try eq(refused.1, s(step["refused"]))
                }
                try eq(floor, credFloor(step["floor_after"]))
            }
        }
        check("credentials: the base-URL and key rules") {
            var checked = 0
            for c in a(cred["resolve_anthropic"]).map(o) {
                let e = o(c["expect"])
                guard let scope = e["scope"] as? String else { continue }
                let entries = o(o(o(c["scopes"])[scope])["entries"])
                func get(_ n: String) -> String? { entries.first { $0.key.lowercased() == n.lowercased() }.map { s($0.value) } }
                let key = get("ANTHROPIC_API_KEY") ?? get("ANTHROPIC_AUTH_TOKEN")
                switch e["detail"] as? String {
                case "base_url_invalid"?:
                    try eq(credBaseUrlValid(value: get("ANTHROPIC_BASE_URL")!), false, s(c["case"]))
                    checked += 1
                case "key_invalid"?:
                    try eq(credKeyValid(value: key!), false, s(c["case"]))
                    checked += 1
                case nil where e["upstream"] != nil:
                    try eq(credKeyValid(value: key!), true, s(c["case"]))
                    if let url = get("ANTHROPIC_BASE_URL") {
                        try eq(credBaseUrlValid(value: url), true, s(c["case"]))
                    } else {
                        try eq(s(e["upstream"]), credDefaultUpstream(), s(c["case"]))
                    }
                    checked += 1
                default:
                    break
                }
            }
            try eq(checked, 29)
            // Codex's (resolve_openai): OPENAI_API_KEY and OPENAI_BASE_URL
            // under the same rules, the default base URL with its /v1.
            checked = 0
            for c in a(cred["resolve_openai"]).map(o) {
                let e = o(c["expect"])
                guard let scope = e["scope"] as? String else { continue }
                let entries = o(o(o(c["scopes"])[scope])["entries"])
                func get(_ n: String) -> String? { entries.first { $0.key.lowercased() == n.lowercased() }.map { s($0.value) } }
                let key = get("OPENAI_API_KEY")
                switch e["detail"] as? String {
                case "base_url_invalid"?:
                    try eq(credBaseUrlValid(value: get("OPENAI_BASE_URL")!), false, s(c["case"]))
                    checked += 1
                case "key_invalid"?:
                    try eq(credKeyValid(value: key!), false, s(c["case"]))
                    checked += 1
                case nil where e["upstream"] != nil:
                    try eq(credKeyValid(value: key!), true, s(c["case"]))
                    if let url = get("OPENAI_BASE_URL") {
                        try eq(credBaseUrlValid(value: url), true, s(c["case"]))
                    } else {
                        try eq(s(e["upstream"]), credDefaultOpenaiBaseUrl(), s(c["case"]))
                    }
                    checked += 1
                default:
                    break
                }
            }
            try eq(checked, 11)
            try eq(credDefaultOpenaiBaseUrl(), "https://api.openai.com/v1")
        }
        check("credentials: a manager's request and synchronous signer (a fresh confirmation)") {
            #if canImport(CryptoKit)
            let log = try credLog()
            let managers = try credManagers()
            let rows = a(cred["rows"]).map(o)
            let cases: [(CredStatementKind, [String: Any])] = [
                (.row, rows[2]), (.manifest, o(a(cred["manifests"])[1])), (.directory, o(cred["directory"])), (.grant, o(a(cred["grants"])[0])),
            ]
            for (kind, v) in cases {
                let statement = unhex(s(v["statement"]))
                let request = try CredStatementRequest(log: log, kind: kind, statement: statement, signer: "mgr-1", keyId: "mgr-1")
                let sr = request.signRequest()
                try eq(sr.purpose, .credentials, "purpose")
                try eq(sr.freshConfirmation, true, "a fresh confirmation")
                try eq(sr.bodyJson, nil as String?, "no body")
                try eq(hex(sr.input), s(v["statement"]), "the statement is the input")
                try eq(hex(request.statementBytes()), s(v["statement"]))
                try eq(hex(try request.finish(signature: unhex(s(v["signature"])))), s(v["signature"]), "the vector's signature")
                let value: String? = kind == .row ? s(rows[2]["value_c1"]) : nil
                let raw = try managers.sign(request: sr)
                _ = try verifyCredStatement(log: log, kind: kind, statement: statement, signature: try request.finish(signature: raw),
                    device: credDevice, valueC1: value)
                let synced = try signCredStatement(provider: managers, log: log, kind: kind, statement: statement, signer: "mgr-1", keyId: "mgr-1")
                _ = try verifyCredStatement(log: log, kind: kind, statement: statement, signature: synced, device: credDevice, valueC1: value)
                try eq(try credRefusal {
                    _ = try signCredStatement(provider: managers, log: log, kind: kind, statement: statement, signer: "mgr-1", keyId: "viewer-1")
                }.0, "bad_signature")
            }
            try eq(try credRefusal {
                _ = try CredStatementRequest(log: log, kind: .row, statement: unhex(s(rows[2]["statement"])), signer: "mgr-ed", keyId: "mgr-ed")
            }.0, "signer_mismatch")
            for c in a(cred["refusals"]).map(o) {
                let name = s(c["name"])
                let cls = s(o(c["expect"])["class"])
                guard name.hasPrefix("row signed by "), cls.hasPrefix("signer_") else { continue }
                let signer = String(name.dropFirst("row signed by ".count).split(separator: ",")[0])
                try eq(try credRefusal {
                    _ = try CredStatementRequest(log: log, kind: .row, statement: unhex(s(c["statement"])), signer: signer, keyId: signer)
                }.0, cls, name)
            }
            try eq(try credTakeoverCounter(highestRead: 7), UInt64(7) + (UInt64(1) << 32))
            try eq(try credRefusal { try credCheckCounter(highestVerified: 7, counter: 7) }.0, "counter_refused")
            #endif
        }
        // A commit case's input (the directory and each scope's state as the
        // Station gave them, the app's floor at its start) and its changes.
        func credCommitInput(_ c: [String: Any]) -> CredCommitInput {
            let scopes: [CredScopeState] = a(c["scopes"]).map(o).map { state in
                let rows: [CredStoredRow] = a(state["rows"]).map(o).map {
                    CredStoredRow(row: credSigned($0), valueC1: s($0["value_c1"]), nameC1: s($0["name_c1"]))
                }
                return CredScopeState(scope: credScopeOf(state["scope"]), key: credKeyOf(state), manifest: credSigned(state["manifest"]), rows: rows)
            }
            let directory: CredSigned? = (c["directory"] as? [String: Any]).map { credSigned($0) }
            return CredCommitInput(signer: s(c["signer"]), index: credKeyOf(o(cred["commits"])["index"]), floor: credStartFloor,
                directory: directory, scopes: scopes)
        }
        func credChangeOf(_ v: Any) -> CredChange {
            let j = o(v)
            let scope: CredScope? = (j["scope"] as? [String: Any]).map { credScopeOf($0) }
            switch s(j["change"]) {
            case "put": return .put(scope: scope!, reference: s(j["ref"]), content: credContentOf(j["content"]))
            case "delete": return .delete(scope: scope!, reference: s(j["ref"]))
            case "add_scope": return .addScope(scope: scope!, key: credKeyOf(j))
            case "delete_scope": return .deleteScope(scope: scope!)
            case "new_key": return .newKey(scope: scope!, key: credKeyOf(j))
            case "new_index_key": return .newIndexKey(key: credKeyOf(j))
            case "names": return .names(list: credListOf(j["content"]))
            case "tools": return .tools(tools: credToolsOf(j["content"]))
            default: return .removeSessions(scope: scope!, reference: s(j["ref"]), sessions: credStrings(j["sessions"]))
            }
        }
        func credChangesOf(_ c: [String: Any]) -> [CredChange] { a(c["changes"]).map { credChangeOf($0) } }
        func credKeyToGrantOf(_ v: Any?) -> CredKeyToGrant {
            let j = o(v)
            let scope: CredScope? = (j["scope"] as? [String: Any]).map { credScopeOf($0) }
            return CredKeyToGrant(grantType: s(j["type"]) == "index" ? .index : .scope, scope: scope, scopeHmac: j["scope_hmac"] as? String,
                kid: s(j["kid"]), dirCounter: u(j["dir_counter"]))
        }
        check("credentials: a commit, byte for byte, says which confirmation it asks") {
            #if canImport(CryptoKit)
            let log = try credLog()
            let managers = try credManagers()
            let cases = a(o(cred["commits"])["cases"]).map(o)
            try eq(cases.count, 37)
            var routine: [String] = []
            for c in cases {
                let name = s(c["name"])
                let e = o(c["expect"])
                let isRoutine = s(e["confirmation"]) == "routine"
                let nonces: [Data] = a(c["nonces"]).map { unhex(s($0)) }
                let commit = try CredCommit.withNonces(log: log, input: credCommitInput(c), changes: credChangesOf(c), keyId: "mgr-1", nonces: nonces)
                let confirmation: CredConfirmation = isRoutine ? .routine : .fresh
                try eq(commit.confirmation(), confirmation, name)
                if commit.confirmation() == .routine { routine.append(name) }
                let rows = commit.rows()
                let expectRows = a(e["rows"]).map(o)
                try eq(rows.count, expectRows.count, name)
                for (i, row) in rows.enumerated() {
                    let x = expectRows[i]
                    let expect = CredCommitRow(scope: credScopeOf(x["scope"]), scopeHmac: s(x["scope_hmac"]), nameHmac: s(x["name_hmac"]),
                        valueC1: s(x["value_c1"]), nameC1: s(x["name_c1"]), statement: unhex(s(x["statement"])))
                    try eq(row, expect, name)
                    guard case let .row(fields) = try credStatementParse(kind: .row, statement: row.statement) else { throw Failure(description: "a row") }
                    try eq(fields.version, u(x["version"]), name)
                }
                let deleted: [CredDeletedRow] = a(e["deleted_rows"]).map(o).map { CredDeletedRow(scopeHmac: s($0["scope_hmac"]), nameHmac: s($0["name_hmac"])) }
                try eq(commit.deletedRows(), deleted, name)
                let expectManifests = a(e["manifests"]).map(o)
                try eq(commit.manifests().map { hex($0) }, expectManifests.map { s($0["statement"]) }, name)
                try eq(commit.deletedScopes(), credStrings(e["deleted_scopes"]), name)
                try eq(hex(commit.directory()), s(o(e["directory"])["statement"]), name)
                let expectGrants: [CredKeyToGrant] = a(e["grants"]).map { credKeyToGrantOf($0) }
                try eq(commit.grants(), expectGrants, name)
                try eq(UInt64(commit.size()), u(e["size"]), name)
                // What the signer's key is asked: one request per statement,
                // in the commit's order, its purpose the commit's
                // confirmation.
                let signed: [[String: Any]] = expectRows + expectManifests + [o(e["directory"])]
                let statements: [String] = signed.map { s($0["statement"]) }
                try eq(commit.statements().map { hex($0) }, statements, name)
                let purpose: SigningPurpose = isRoutine ? .credentialsRoutine : .credentials
                let requests = commit.signRequests()
                try eq(requests.count, signed.count, name)
                for (i, sr) in requests.enumerated() {
                    try eq(sr.purpose, purpose, name)
                    try eq(sr.freshConfirmation, !isRoutine, name)
                    try eq(sr.keyId, "mgr-1")
                    try eq(sr.bodyJson, nil as String?, "no body")
                    try eq(hex(sr.input), statements[i], name)
                }
                // The vectors' signatures (RFC 6979) through finish; a
                // signature of another statement, or another number of
                // them, is refused.
                let signatures: [Data] = signed.map { unhex(s($0["signature"])) }
                let finished = try commit.finish(signatures: signatures)
                try eq(finished.map { hex($0.statement) }, statements, name)
                try eq(finished.map { hex($0.signature) }, signed.map { s($0["signature"]) }, name)
                let fewer = Array(signatures.dropFirst())
                let short = try credRefusal { _ = try commit.finish(signatures: fewer) }
                try eq(short.0, "malformed", name)
                try eq(short.1, "a commit takes one signature for each of its statements", name)
                let rotated = fewer + [signatures[0]]
                try eq(try credRefusal { _ = try commit.finish(signatures: rotated) }.0, "bad_signature", name)
                // Through the provider: it is asked the commit's purpose for
                // every statement, and its signatures verify.
                let asked = managers.requests.count
                try eq(try signCredCommit(provider: managers, commit: commit).map { hex($0.statement) }, statements, name)
                let purposes: [SigningPurpose] = managers.requests.dropFirst(asked).map { $0.purpose }
                try eq(purposes, signed.map { _ in purpose }, name)
                // Two nonces for every row it seals.
                let extra = try credRefusal {
                    _ = try CredCommit.withNonces(log: log, input: credCommitInput(c), changes: credChangesOf(c), keyId: "mgr-1",
                        nonces: nonces + [Data(count: 24)])
                }
                try eq(extra.0, "malformed", name)
                try eq(extra.1, "a commit takes two nonces for every row it seals", name)
                // With nonces of its own: the same confirmation, other
                // seals, and a reader takes it (the directory above the one
                // before, each manifest its pin, each row its manifest's
                // entry).
                let fresh = try CredCommit(log: log, input: credCommitInput(c), changes: credChangesOf(c), keyId: "mgr-1")
                try eq(fresh.confirmation(), confirmation, name)
                let freshRows = fresh.rows()
                for (i, row) in freshRows.enumerated() { try eq(row.valueC1 != s(expectRows[i]["value_c1"]), true, name) }
                let all = try signCredCommit(provider: managers, commit: fresh)
                var floor = credStartFloor
                if let before = c["directory"] as? [String: Any] {
                    floor = try credCheckDirectory(log: log, floor: credStartFloor, directory: credSigned(before)).floor
                }
                let directory = all[all.count - 1]
                let checked = try credCheckDirectory(log: log, floor: floor, directory: directory)
                try eq(checked.floor.counter, floor.counter + 1, name)
                for manifest in all[freshRows.count..<(all.count - 1)] {
                    guard case let .manifest(fields) = try credStatementParse(kind: .manifest, statement: manifest.statement) else {
                        throw Failure(description: "a manifest")
                    }
                    let pin = try credCheckManifest(log: log, floor: checked.floor, directory: directory, scopeHmac: fields.scopeHmac, manifest: manifest)
                    guard case .pinned = pin else { throw Failure(description: "\(name): a manifest that isn't its directory's pin") }
                    for (i, row) in freshRows.enumerated() where row.scopeHmac == fields.scopeHmac {
                        _ = try credCheckRow(log: log, floor: checked.floor, directory: directory, scopeHmac: fields.scopeHmac, manifest: manifest,
                            nameHmac: row.nameHmac, row: all[i], valueC1: row.valueC1, nameC1: row.nameC1)
                    }
                }
            }
            try eq(routine, ["a_new_key_from_the_service", "a_session_ended", "a_new_key_with_its_sessions_row",
                "the_last_session_ended", "a_connection_ticked_as_a_whole", "another_connection_ticked",
                "only_the_secret_changed", "built_in_tools_ticked", "agent_tools_ticked_moved_and_removed",
                "a_built_in_tools_text_put_back", "an_mcp_server_off"])
            #endif
        }
        check("credentials: a commit that breaks a rule, or isn't on a verified state, is refused") {
            let log = try credLog()
            let commits = o(cred["commits"])
            let refused = a(commits["refused"]).map(o)
            try eq(refused.count, 48)
            // A manifest that isn't the directory's pin, or isn't its
            // scope's, is refused by the binding's own check of the state,
            // in the reader's words.
            let bindingsWords: [String: String] = [
                "a_stale_manifest": "the manifest counter isn't the directory's pin",
                "a_manifest_of_another_scope": "the manifest's scope_hmac isn't the scope asked for (not in the directory)",
            ]
            for c in refused {
                let name = s(c["name"])
                let (code, detail) = try credRefusal {
                    _ = try CredCommit(log: log, input: credCommitInput(c), changes: credChangesOf(c), keyId: s(c["signer"]))
                }
                try eq(code, s(c["class"]), name)
                try eq(detail, bindingsWords[name] ?? s(c["reason"]), name)
            }
            // What the binding checks itself before the core builds: the
            // directory against the app's floor, each manifest as the
            // directory's pin, and a first commit only on a floor that saw
            // no directory.
            let cases = a(commits["cases"]).map(o)
            guard let c = cases.first(where: { s($0["name"]) == "a_new_key_from_the_service" }) else { throw Failure(description: "the case") }
            func build(_ of: [String: Any], _ edit: (inout CredCommitInput) -> Void) throws -> CredCommit {
                var input = credCommitInput(of)
                edit(&input)
                return try CredCommit(log: log, input: input, changes: credChangesOf(of), keyId: "mgr-1")
            }
            _ = try build(c) { _ in }
            try eq(try credRefusal { _ = try build(c) { $0.directory!.signature[7] ^= 1 } }.0, "bad_signature", "a forged directory")
            try eq(try credRefusal { _ = try build(c) { $0.floor = CredFloor(counter: UInt64(1) << 40, hash: nil) } }.0, "mismatch", "below the floor")
            try eq(try credRefusal { _ = try build(c) { $0.scopes[0].manifest.signature[7] ^= 1 } }.0, "bad_signature", "a forged manifest")
            let unpinned = try credRefusal { _ = try build(c) { $0.directory = nil } }
            try eq(unpinned.0, "mismatch")
            try eq(unpinned.1, "a scope's manifest isn't the directory's pin")
            let first = cases[0]
            try eq((first["directory"] as? [String: Any]) == nil, true, "the account's first commit")
            try eq(try credRefusal { _ = try build(first) { $0.floor = CredFloor(counter: 3, hash: nil) } }.0, "counter_refused")
            try eq(try credRefusal { _ = try build(first) { $0.index.key = Data($0.index.key.dropFirst()) } }.0, "malformed", "a short index key")
        }
        check("credentials: a commit at its size is taken, one over it refused") {
            let z = o(o(cred["commits"])["size"])
            let scope = credScopeOf(z["scope"])
            let rows = Int(u(z["rows"]))
            func put(_ i: Int, _ length: UInt64) -> CredChange {
                let number = String(repeating: "0", count: 3 - String(i).count) + String(i)
                let value = String(repeating: "x", count: Int(length))
                return .put(scope: scope, reference: "LARGE_" + number, content: .value(value: value, sessions: [s(z["session"])]))
            }
            func build(_ last: UInt64) throws -> CredCommit {
                let input = CredCommitInput(signer: "mgr-1", index: credKeyOf(o(cred["commits"])["index"]), floor: credStartFloor,
                    directory: nil, scopes: [])
                var changes: [CredChange] = [.addScope(scope: scope, key: credKeyOf(z))]
                for i in 0..<rows { changes.append(put(i, i == rows - 1 ? last : u(z["largest"]))) }
                return try CredCommit(log: try credLog(), input: input, changes: changes, keyId: "mgr-1")
            }
            let cases = a(z["cases"]).map(o)
            try eq(u(cases[0]["size"]), u(z["max"]))
            try eq(UInt64(try build(u(cases[0]["last"])).size()), u(cases[0]["size"]))
            let over = try credRefusal { _ = try build(u(cases[1]["last"])) }
            try eq(over.0, s(cases[1]["class"]))
            try eq(over.1, s(cases[1]["reason"]))
        }
        check("credentials: a commit's keys, granted to current hosts") {
            #if canImport(CryptoKit)
            let log = try credLog()
            let managers = try credManagers()
            let commits = o(cred["commits"])
            let grants = a(commits["grants"]).map(o)
            try eq(grants.count, 4)
            for g in grants {
                try eq(s(g["device_id"]), credDevice.deviceId)
                let toGrant = credKeyToGrantOf(g["grant"])
                // The vector's ephemeral: its seal and its statement byte
                // for byte; signed as any one statement, with a fresh
                // confirmation.
                let made = try credGrantRequestWithIkm(log: log, signer: "mgr-1", grant: toGrant, key: credKeyOf(g), device: credDevice,
                    ikmE: unhex(s(g["ikm_e"])))
                try eq(hex(made.sealed.encappedKey), s(g["encapped_key"]))
                try eq(hex(made.sealed.ciphertext), s(g["ciphertext"]))
                try eq(hex(made.statement), s(g["statement"]))
                let request = try CredStatementRequest(log: log, kind: .grant, statement: made.statement, signer: "mgr-1", keyId: "mgr-1")
                let sr = request.signRequest()
                try eq(sr.purpose, .credentials, "purpose")
                try eq(sr.freshConfirmation, true, "a fresh confirmation")
                try eq(hex(try request.finish(signature: unhex(s(g["signature"])))), s(g["signature"]))
                // A fresh ephemeral: another seal, which its statement
                // names; the host takes it.
                let fresh = try credGrantRequest(log: log, signer: "mgr-1", grant: toGrant, key: credKeyOf(g), device: credDevice)
                try eq(hex(fresh.sealed.encappedKey) != s(g["encapped_key"]), true)
                guard case let .grant(parsed) = try credStatementParse(kind: .grant, statement: fresh.statement) else {
                    throw Failure(description: "a grant")
                }
                try eq(parsed.sealedHash, fresh.sealed.sealedHash)
                try eq(parsed.kid, toGrant.kid)
                try eq(parsed.scopeHmac, toGrant.scopeHmac)
                try eq(parsed.dirCounter, toGrant.dirCounter)
                try eq(parsed.grantType, toGrant.grantType)
                try eq(parsed.deviceId, credDevice.deviceId)
                try eq(hex(parsed.devicePub), s(credDerived["device_pub"]))
                let signature = try signCredStatement(provider: managers, log: log, kind: .grant, statement: fresh.statement, signer: "mgr-1", keyId: "mgr-1")
                _ = try verifyCredStatement(log: log, kind: .grant, statement: fresh.statement, signature: signature, device: credDevice, valueC1: nil)
            }
            let refused = a(commits["grants_refused"]).map(o)
            try eq(refused.count, 4)
            for g in refused {
                let to = CredDevice(deviceId: s(g["device_id"]), devicePub: unhex(s(g["device_pub"])))
                let got = try credRefusal {
                    _ = try credGrantRequest(log: log, signer: "mgr-1", grant: credKeyToGrantOf(g["grant"]), key: credKeyOf(g), device: to)
                }
                try eq(got.0, s(g["class"]), s(g["about"]))
                try eq(got.1, s(g["reason"]), s(g["about"]))
            }
            // A signer a reader refuses signs no grant.
            let g0 = grants[0]
            try eq(try credRefusal {
                _ = try credGrantRequest(log: log, signer: "viewer-1", grant: credKeyToGrantOf(g0["grant"]), key: credKeyOf(g0), device: credDevice)
            }.0, "signer_not_manager")
            // The keys a committed directory pins; never from one the app
            // didn't verify.
            let held = o(commits["held"])
            let heldKeys = a(held["keys"]).map(o)
            try eq(heldKeys.count, 5)
            for k in heldKeys {
                func get() throws -> CredKeyToGrant {
                    if let scope = k["scope"] as? [String: Any] {
                        return try credKeyToGrantScope(log: log, floor: credStartFloor, directory: credSigned(held["directory"]),
                            index: credKeyOf(commits["index"]), scope: credScopeOf(scope))
                    }
                    return try credKeyToGrantIndex(log: log, floor: credStartFloor, directory: credSigned(held["directory"]))
                }
                if let expect = k["expect"] as? [String: Any] {
                    try eq(try get(), credKeyToGrantOf(expect), js(k))
                } else {
                    let got = try credRefusal { _ = try get() }
                    try eq(got.0, s(k["class"]), js(k))
                    try eq(got.1, s(k["reason"]), js(k))
                }
            }
            var forged = credSigned(held["directory"])
            forged.signature[9] ^= 1
            try eq(try credRefusal { _ = try credKeyToGrantIndex(log: log, floor: credStartFloor, directory: forged) }.0, "bad_signature")
            #endif
        }
        check("credentials: who holds which key, and what a list's change calls for") {
            let h = o(cred["holders"])
            func view(_ v: Any?) -> CredListView {
                let j = o(v)
                let groups: [CredLiveGroup] = a(j["groups"]).map(o).map {
                    CredLiveGroup(groupId: s($0["group_id"]), hosts: credStrings($0["hosts"]), repos: credStrings($0["repos"]))
                }
                return CredListView(hosts: credStrings(j["hosts"]), groups: groups)
            }
            let calledFor = a(h["called_for"]).map(o)
            let good = view(calledFor[0]["view"])
            let invalid = a(h["invalid"]).map(o)
            try eq(invalid.count, 10)
            for c in invalid {
                let reason = s(c["reason"])
                let alone = try credRefusal { _ = try credKeysCalledFor(view: view(c), scopes: []) }
                try eq(alone.0, "malformed", js(c))
                try eq(alone.1, reason, js(c))
                // As either side of a change, too.
                let after = try credRefusal { _ = try credChangeCallsFor(before: good, after: view(c), scopes: []) }
                try eq(after.0, "malformed", js(c))
                try eq(after.1, reason, js(c))
                let before = try credRefusal { _ = try credChangeCallsFor(before: view(c), after: good, scopes: []) }
                try eq(before.0, "malformed", js(c))
                try eq(before.1, reason, js(c))
            }
            try eq(calledFor.count, 4)
            for c in calledFor {
                let expect: [CredHostKeys] = a(c["expect"]).map(o).map { CredHostKeys(hostId: s($0["host_id"]), scopes: credScopesOf($0["scopes"])) }
                try eq(try credKeysCalledFor(view: view(c["view"]), scopes: credScopesOf(c["scopes"])), expect, s(c["about"]))
            }
            let changes = a(h["changes"]).map(o)
            try eq(changes.count, 6)
            for c in changes {
                let e = o(c["expect"])
                let expect = CredKeyChanges(indexKey: (e["index_key"] as? Bool) == true, newKeys: credScopesOf(e["new_keys"]), deleted: credScopesOf(e["deleted"]))
                try eq(try credChangeCallsFor(before: view(c["before"]), after: view(c["after"]), scopes: credScopesOf(c["scopes"])), expect, s(c["name"]))
            }
        }

        // The host lock statement over designs/protocol/fixtures/credentials/
        // host-lock-v1.json (designs/credentials.md, "Lock by hand, and the
        // off switch"), against the credentials vectors' device list: the
        // statement read strictly, a manager's HostLockRequest (the host's
        // previous statement passed as a Station gave it, a CredSigned or
        // nil; its counter, the confirmation the core says it asks and the
        // purpose its signRequest() carries), the synchronous signer, and
        // the three verifiers (a Station's, a custodian's, the host's own),
        // every refusal by class and reason. CryptoKit's signatures are
        // randomized, so they are checked to verify (the RFC 6979 ones are
        // the vectors').
        let hl = o(try decodeVectors(Data(contentsOf: credDir.appendingPathComponent("host-lock-v1.json"))))
        let hlInputs = o(hl["inputs"])
        func hlFrozen() throws -> MembershipLog {
            let frozen = try credLog()
            let n = o(credList["now"])
            _ = try frozen.extend(entries: [js(credList["fork"]!)], now: HostClock(wallMs: u(n["wall_ms"]), monoMs: u(n["mono_ms"]), bootId: s(n["boot_id"])))
            try eq(frozen.frozen() != nil, true, "the fork freezes the list")
            return frozen
        }
        // A counter or a time: a decimal string.
        func hlNumber(_ v: Any?) throws -> UInt64 {
            guard let n = UInt64(s(v)) else { throw Failure(description: "not a u64: \(s(v))") }
            return n
        }
        func hlFlag(_ v: Any?) -> Bool { (v as? Bool) == true }
        func hlRefused(_ expect: [String: Any], _ what: String, _ f: () throws -> Void) throws {
            let got = try credRefusal(f)
            try eq(got.0, s(expect["class"]), what)
            try eq(got.1, s(expect["reason"]), what)
        }
        check("host lock: statements read strictly, and refused by every function that takes one") {
            let log = try credLog()
            let statements = a(hl["statements"]).map(o)
            try eq(statements.count, 10)
            for c in statements {
                let counter = try hlNumber(c["counter"])
                let time = try hlNumber(c["time"])
                let expect = HostLock(account: s(c["account"]), signer: s(c["signer"]), hostId: s(c["host_id"]), counter: counter,
                    locked: hlFlag(c["locked"]), auto: hlFlag(c["auto"]), time: time)
                try eq(try hostLockParse(statement: unhex(s(c["statement"]))), expect, s(c["name"]))
            }
            let refused = a(hl["parse_refused"]).map(o)
            try eq(refused.count, 28)
            for c in refused {
                let statement = unhex(s(c["statement"]))
                let name = s(c["name"])
                try hlRefused(c, name) { _ = try hostLockParse(statement: statement) }
                try hlRefused(c, name) { _ = try verifyHostLock(log: log, statement: statement, signature: Data(count: 64), heldCounter: 0) }
                try hlRefused(c, name) {
                    _ = try verifyHostLockForCustodian(log: log, statement: statement, signature: Data(count: 64), highestSeen: 0)
                }
                try hlRefused(c, name) {
                    _ = try verifyHostLockForHost(log: log, statement: statement, signature: Data(count: 64), hostId: "dev-1", appliedCounter: 0)
                }
                let previous = CredSigned(statement: statement, signature: Data(count: 64))
                try hlRefused(c, name) {
                    _ = try HostLockRequest(log: log, signer: "mgr-1", hostId: "dev-1", locked: true, autoUnlock: true, time: 1, previous: previous,
                        keyId: "mgr-1")
                }
            }
        }
        check("host lock: a manager's request sets the counter and says its confirmation (routine, or fresh toward access)") {
            let log = try credLog()
            let frozen = try hlFrozen()
            let requests = a(hl["requests"]).map(o)
            try eq(requests.count, 89)
            #if canImport(CryptoKit)
            // The vectors' signers as the app's provider.
            let managers = CryptoKitKeys()
            for mem in a(hlInputs["signers"]).map(o) {
                if s(mem["alg"]) == "p256" { try managers.addP256(s(mem["device_id"]), secret: unhex(s(mem["secret"]))) }
                else { try managers.addEd25519(s(mem["device_id"]), seed: unhex(s(mem["secret"]))) }
            }
            #endif
            var routine = 0
            var fresh = 0
            var refused = 0
            // After a previous statement that can't be checked (its signer
            // isn't a current manager): how many asked the fresh
            // confirmation, how many none.
            var unchecked = [0, 0]
            for c in requests {
                let name = s(c["name"])
                let list = hlFlag(c["frozen"]) ? frozen : log
                let signer = s(c["signer"])
                let hostId = s(c["host_id"])
                let locked = hlFlag(c["locked"])
                let auto = hlFlag(c["auto"])
                let time = try hlNumber(c["time"])
                // The previous statement, passed through as a Station gave it.
                let previous: CredSigned? = (c["previous"] as? [String: Any]).map { credSigned($0) }
                func build() throws -> HostLockRequest {
                    try HostLockRequest(log: list, signer: signer, hostId: hostId, locked: locked, autoUnlock: auto, time: time, previous: previous,
                        keyId: signer)
                }
                let e = o(c["expect"])
                if e["class"] != nil {
                    try hlRefused(e, name) { _ = try build() }
                    refused += 1
                    continue
                }
                let request = try build()
                // The confirmation, and the purpose the key is asked with.
                let isFresh = s(e["confirmation"]) == "fresh"
                let confirmation: CredConfirmation = isFresh ? .fresh : .routine
                let purpose: SigningPurpose = isFresh ? .hostLock : .hostLockRoutine
                try eq(request.confirmation(), confirmation, name)
                if isFresh { fresh += 1 } else { routine += 1 }
                let sr = request.signRequest()
                try eq(sr.purpose, purpose, name)
                try eq(sr.freshConfirmation, isFresh, name)
                try eq(sr.keyId, signer, name)
                try eq(sr.label, "atem-host-lock-v1")
                try eq(sr.bodyJson, nil as String?, "no body")
                try eq(hex(sr.input), s(e["statement"]), "the statement is the input")
                // The statement: the counter set, the fields as asked.
                try eq(hex(request.statementBytes()), s(e["statement"]), name)
                let lock = request.statement()
                let counter = try hlNumber(e["counter"])
                try eq(lock, HostLock(account: s(hlInputs["account"]), signer: signer, hostId: hostId, counter: counter, locked: locked, auto: auto,
                    time: time), name)
                try eq(try hostLockParse(statement: request.statementBytes()), lock, name)
                // The vectors' signature, which a Station takes.
                let signature = unhex(s(e["signature"]))
                try eq(hex(try request.finish(signature: signature)), s(e["signature"]), name)
                try eq(try verifyHostLock(log: list, statement: request.statementBytes(), signature: signature, heldCounter: lock.counter - 1), lock,
                    name)
                // A custodian that saw the previous statement takes it, and
                // again once seen.
                for seen in [lock.counter - 1, lock.counter] {
                    try eq(try verifyHostLockForCustodian(log: list, statement: request.statementBytes(), signature: signature, highestSeen: seen),
                        lock, name)
                }
                if let before = previous {
                    let beforeCounter = try hostLockParse(statement: before.statement).counter
                    try eq(lock.counter, beforeCounter + 1, name)
                    // One a custodian can't check leaves only `locked` set
                    // with `auto` clear routine.
                    var cantBeChecked: String? = nil
                    do {
                        _ = try verifyHostLockForCustodian(log: list, statement: before.statement, signature: before.signature,
                            highestSeen: beforeCounter)
                    } catch let err as AtemError {
                        guard case let .Credential(code, _) = err else { throw err }
                        cantBeChecked = code
                    }
                    if let code = cantBeChecked {
                        try eq(code, "signer_not_manager", name)
                        try eq(!isFresh, locked && !auto, name)
                        unchecked[isFresh ? 0 : 1] += 1
                    }
                } else {
                    try eq(lock.counter, 1, name)
                    try eq(isFresh, false, name)
                }
                #if canImport(CryptoKit)
                // Signed at once: the provider is asked exactly that request.
                let asked = managers.requests.count
                let synced = try signHostLock(provider: managers, request: request)
                try eq(managers.requests.count, asked + 1, name)
                try eq(managers.requests[asked].purpose, purpose, name)
                try eq(managers.requests[asked].freshConfirmation, isFresh, name)
                try eq(hex(managers.requests[asked].input), s(e["statement"]), name)
                try eq(try verifyHostLock(log: list, statement: request.statementBytes(), signature: synced, heldCounter: lock.counter - 1), lock,
                    name)
                #endif
            }
            try eq([routine, fresh, refused], [25, 23, 41])
            try eq(unchecked, [14, 7])
            // finish takes only the signer's signature over the held statement.
            let request = try HostLockRequest(log: log, signer: "mgr-1", hostId: "dev-1", locked: false, autoUnlock: true, time: 7, previous: nil,
                keyId: "mgr-1")
            let short = try credRefusal { _ = try request.finish(signature: Data(count: 63)) }
            try eq(short.0, "bad_signature")
            try eq(short.1, "a signature is 64 bytes")
            #if canImport(CryptoKit)
            let other = try HostLockRequest(log: log, signer: "mgr-1", hostId: "dev-1", locked: false, autoUnlock: true, time: 7, previous: nil,
                keyId: "mgr-old")
            try eq(try credRefusal { _ = try signHostLock(provider: managers, request: other) }.0, "bad_signature")
            #endif
        }
        check("host lock: a Station verifies, each refusal by its class and reason") {
            let log = try credLog()
            let frozen = try hlFrozen()
            let cases = a(hl["verify"]).map(o)
            try eq(cases.count, 40)
            var accepted = 0
            for c in cases {
                let name = s(c["name"])
                let statement = unhex(s(c["statement"]))
                let held = try hlNumber(c["held_counter"])
                func verify() throws -> HostLock {
                    try verifyHostLock(log: hlFlag(c["frozen"]) ? frozen : log, statement: statement, signature: unhex(s(c["signature"])),
                        heldCounter: held)
                }
                let e = o(c["expect"])
                if hlFlag(e["accepted"]) {
                    try eq(try verify(), try hostLockParse(statement: statement), name)
                    accepted += 1
                } else {
                    try hlRefused(e, name) { _ = try verify() }
                }
            }
            try eq(accepted, 8)
        }
        check("host lock: a custodian verifies the statement it read, its counter not below the highest it has seen") {
            let log = try credLog()
            let frozen = try hlFrozen()
            let cases = a(hl["verify_for_custodian"]).map(o)
            try eq(cases.count, 42)
            var accepted = 0
            var again = 0
            for c in cases {
                let name = s(c["name"])
                let statement = unhex(s(c["statement"]))
                let seen = try hlNumber(c["highest_seen"])
                func verify() throws -> HostLock {
                    try verifyHostLockForCustodian(log: hlFlag(c["frozen"]) ? frozen : log, statement: statement,
                        signature: unhex(s(c["signature"])), highestSeen: seen)
                }
                let e = o(c["expect"])
                if hlFlag(e["accepted"]) {
                    let lock = try verify()
                    try eq(lock, try hostLockParse(statement: statement), name)
                    try eq(lock.counter >= seen, true, name)
                    if lock.counter == seen { again += 1 }
                    accepted += 1
                } else {
                    try hlRefused(e, name) { _ = try verify() }
                }
            }
            // Two of them the statement the custodian saw already, read again.
            try eq([accepted, again], [11, 2])
        }
        check("host lock: the host verifies its own, a past manager's only when it takes access away, on a frozen list too") {
            let log = try credLog()
            let frozen = try hlFrozen()
            let cases = a(hl["verify_for_host"]).map(o)
            try eq(cases.count, 48)
            var accepted = 0
            // On a frozen list: accepted, and refused by another code than
            // list_frozen.
            var onFrozen = [0, 0]
            for c in cases {
                let name = s(c["name"])
                let statement = unhex(s(c["statement"]))
                let applied = try hlNumber(c["applied_counter"])
                let isFrozen = hlFlag(c["frozen"])
                func verify() throws -> HostLock {
                    try verifyHostLockForHost(log: isFrozen ? frozen : log, statement: statement, signature: unhex(s(c["signature"])),
                        hostId: s(c["host_id"]), appliedCounter: applied)
                }
                let e = o(c["expect"])
                if hlFlag(e["accepted"]) {
                    try eq(try verify(), try hostLockParse(statement: statement), name)
                    accepted += 1
                    if isFrozen { onFrozen[0] += 1 }
                } else {
                    try hlRefused(e, name) { _ = try verify() }
                    try eq(s(e["class"]) != "list_frozen", true, name)
                    if isFrozen { onFrozen[1] += 1 }
                }
            }
            try eq(accepted, 13)
            try eq(onFrozen, [3, 8])
        }

        // The owner's commands over designs/protocol/fixtures/session/
        // commands-v1.json (session-v1 R9.19), against the credentials
        // vectors' device list and signers: the statement read strictly, a
        // device's CommandRequest (its bytes, the fresh confirmation it asks,
        // its finish and the synchronous signer), what the builder refuses
        // before the person is asked, a text's problem, and each message a
        // host sends, read or refused with why.
        let cmd = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("session").appendingPathComponent("commands-v1.json"))))
        func cmdStatement(_ v: Any?) -> CommandStatement {
            let f = o(v)
            let run: CommandRunStatement? = s(f["kind"]) == "on" ? nil : CommandRunStatement(sessionId: s(f["session_id"]), processGen: s(f["process_gen"]),
                text: s(f["text"]), inChat: s(f["kind"]) == "chat")
            return CommandStatement(account: s(f["account"]), signer: s(f["signer"]), hostId: s(f["host_id"]), channelId: s(f["channel_id"]),
                ageMs: u(f["age_ms"]), runId: s(f["run_id"]), run: run)
        }
        check("commands: each statement read, signed with a fresh confirmation and finished, or refused with why") {
            let log = try credLog()
            #if canImport(CryptoKit)
            let signers = CryptoKitKeys()
            for mem in a(hlInputs["signers"]).map(o) {
                if s(mem["alg"]) == "p256" { try signers.addP256(s(mem["device_id"]), secret: unhex(s(mem["secret"]))) }
                else { try signers.addEd25519(s(mem["device_id"]), seed: unhex(s(mem["secret"]))) }
            }
            #endif
            let statements = a(cmd["statements"]).map(o)
            try eq(statements.count, 13)
            for c in statements {
                let name = s(c["name"])
                let statement = cmdStatement(c["fields"])
                try eq(try commandStatementRead(statement: unhex(s(c["statement"]))), statement, name)
                let request = try CommandRequest(log: log, statement: statement, keyId: statement.signer)
                try eq(request.statement(), statement, name)
                try eq(hex(request.statementBytes()), s(c["statement"]), name)
                let sr = request.signRequest()
                try eq(sr.keyId, statement.signer, name)
                try eq(sr.purpose, SigningPurpose.command, name)
                try eq(sr.freshConfirmation, true, name)
                try eq(sr.label, "atem-command-v1", name)
                try eq(hex(sr.input), s(c["statement"]), name)
                try eq(sr.bodyJson, nil as String?, name)
                let signed = try request.finish(signature: unhex(s(c["signature"])))
                try eq(signed, CredSigned(statement: unhex(s(c["statement"])), signature: unhex(s(c["signature"]))), name)
                #if canImport(CryptoKit)
                // CryptoKit's ECDSA is randomized: what it signs verifies.
                let synced = try signCommand(provider: signers, request: request)
                try eq(try request.finish(signature: synced.signature), synced, name)
                try eq(signers.requests.last?.purpose, SigningPurpose.command, name)
                let other = try CommandRequest(log: log, statement: statement, keyId: "mgr-old")
                try throwsCode("bad_signature") { _ = try signCommand(provider: signers, request: other) }
                #endif
                try throwsCode("bad_signature") { _ = try request.finish(signature: Data(repeating: 1, count: 64)) }
            }
            let unread = a(cmd["parse_refused"]).map(o)
            try eq(unread.count, 57)
            for c in unread {
                try refusedFor(s(c["why"]), s(c["name"])) { _ = try commandStatementRead(statement: unhex(s(c["statement"]))) }
            }
            let frozen = try hlFrozen()
            let refused = a(cmd["requests_refused"]).map(o)
            try eq(refused.count, 18)
            for c in refused {
                var detail: String? = nil
                do {
                    _ = try CommandRequest(log: hlFlag(c["frozen"]) ? frozen : log, statement: cmdStatement(c["fields"]), keyId: "k")
                } catch let AtemError.Request(why) {
                    detail = why
                }
                try eq(detail, s(c["detail"]), s(c["name"]))
            }
            let texts = a(cmd["texts"]).map(o)
            try eq(texts.count, 164)
            for c in texts {
                let problem = commandTextProblem(text: s(c["text"])).map { snake("\($0)") }
                try eq(problem, c["problem"] as? String, s(c["name"]))
            }
            let chats = a(cmd["chat_texts"]).map(o)
            try eq(chats.count, 31)
            for c in chats { try eq(isChatCommand(text: s(c["text"])), hlFlag(c["chat"]), s(c["name"])) }
            // A `!` command's two calls on a connection.
            _ = ClientConnection.chatCommandRequest(log:sessionId:text:nowMs:)
            _ = ClientConnection.submitChatCommand(command:nowMs:)
        }
        check("commands: each message a host sends, read or refused with why") {
            func number(_ v: Any?) -> UInt64? { (v as? NSNumber)?.uint64Value }
            func state(_ name: String) throws -> CommandRunState {
                switch name {
                case "running": return .running
                case "exited": return .exited
                case "stopped": return .stopped
                case "timed_out": return .timedOut
                case "failed": return .failed
                default: throw Failure(description: "not a state: \(name)")
                }
            }
            func run(_ v: Any?) throws -> CommandRun {
                let r = o(v)
                return CommandRun(runId: s(r["run_id"]), deviceId: s(r["device_id"]), text: s(r["text"]), startedAt: u(r["started_at"]),
                    endedAt: number(r["ended_at"]), elapsedMs: u(r["elapsed_ms"]), state: try state(s(r["state"])),
                    exitCode: number(r["exit_code"]).map { UInt8($0) }, size: u(r["size"]))
            }
            func want(_ d: [String: Any]) throws -> CommandMessage {
                let re = d["re"] as? String
                switch s(d["op"]) {
                case "commands": return .commands(re: re, on: hlFlag(d["on"]))
                case "command": return .command(re: re, sessionId: s(d["session_id"]), run: try run(d["run"]))
                case "command_runs":
                    return .commandRuns(re: s(d["re"]), sessionId: d["session_id"] as? String, runs: try a(d["runs"]).map { try run($0) })
                default:
                    return .commandText(re: s(d["re"]), runId: s(d["run_id"]), from: u(d["from"]), text: s(d["text"]), next: u(d["next"]))
                }
            }
            let read = a(cmd["read"]).map(o)
            try eq(read.count, 17)
            for c in read {
                try eq(try commandMessageRead(messageJson: js(c["message"]!)), try want(o(o(c["message"])["data"])), s(c["name"]))
            }
            let refused = a(cmd["refused"]).map(o)
            try eq(refused.count, 39)
            for c in refused { try refusedFor(s(c["why"]), s(c["name"])) { _ = try commandMessageRead(messageJson: js(c["message"]!)) } }
            for c in a(cmd["requests"]).map(o) {
                try refusedFor("op", s(c["name"])) { _ = try commandMessageRead(messageJson: js(c["message"]!)) }
            }
            let loose = a(cmd["not_strict"]).map(o)
            try eq(loose.count, 4)
            for c in loose { try throwsCode("not_strict_json") { _ = try commandMessageRead(messageJson: s(c["message_json"])) } }
        }

        // Unlock custody (#234) over designs/protocol/fixtures/custody/
        // custody-v1.json, r9-vectors-push-hint's unlock part and
        // r9-vectors-station-calls' custody section: the custodians at every
        // head, every object's read and derived values, every read in the
        // two phases (CryptoKit's HPKE open between them) and through the
        // provider, the bridges, the Station's put check and deletions, the
        // request checks with each refusal's denial, the release logs, the
        // grants and the host's grant checks, a custodian's grant (purpose
        // UnlockGrant, finished after the prompt), the frames, the hints and
        // the ops. Twelve checks.
        let cust = o(try decodeVectors(Data(contentsOf: dir.appendingPathComponent("custody").appendingPathComponent("custody-v1.json"))))
        let custInputs = o(cust["inputs"])
        let custKeys = o(custInputs["keys"])
        let custChain = a(cust["chain"]).map { js(o($0)["entry"]!) }
        var custLogs: [UInt64: MembershipLog] = [:]
        for h in 1...custChain.count {
            custLogs[UInt64(h)] = try MembershipLog.verify(accountId: s(custInputs["account_id"]), genesisHash: s(custInputs["genesis_hash"]),
                entries: Array(custChain[0..<h]), now: HostClock(wallMs: 1793264500000, monoMs: 1000, bootId: "boot-1"))
        }
        func custLog(_ head: Any?) -> MembershipLog { custLogs[u(head)]! }
        var custObjects: [String: String] = [:]
        var custDetails: [String: [String: Any]] = [:]
        for v in a(cust["objects"]).map(o) {
            custObjects[s(v["name"])] = js(v["object"]!)
            custDetails[s(v["name"])] = o(v["details"])
        }
        let custStore = SoftwareKeyStore()
        for (name, value) in custKeys {
            let k = o(value)
            if let secret = k["auth_secret"] as? String {
                if s(k["auth_alg"]) == "p256" { try custStore.insertP256(keyId: name, secret: unhex(secret)) } else { try custStore.insertEd25519(keyId: name, seed: unhex(secret)) }
                try custStore.insertX25519(keyId: "\(name)/enc", secret: unhex(s(k["enc_secret"])))
            }
        }
        try custStore.insertX25519(keyId: "E", secret: unhex(s(o(custKeys["E"])["secret"])))
        let custProvider = custStore.provider()
        // The app's own HPKE open: CryptoKit's where there is one.
        func custOpen(_ keyId: String, _ enc: Data, _ ct: Data, _ info: Data) throws -> Data? {
            #if canImport(CryptoKit)
            let ck = CryptoKitKeys()
            let secretHex = keyId == "E" ? s(o(custKeys["E"])["secret"]) : s(o(custKeys[String(keyId.dropLast(4))])["enc_secret"])
            try ck.addX25519(keyId, secret: unhex(secretHex))
            let provider: AppKeyProvider = ck
            #else
            let provider = custProvider
            #endif
            do {
                return try provider.hpkeOpen(keyId: keyId, enc: enc, ct: ct, info: info, aad: Data())
            } catch ProviderError.OpenFailed {
                return nil
            }
        }
        func custodyRefusal(_ f: () throws -> Void) throws -> (String, String, UnlockDenied?) {
            do {
                try f()
            } catch let e as AtemError {
                if case let .Custody(code, detail, denied) = e { return (code, detail, denied) }
                throw Failure(description: "not a custody refusal: \(e)")
            }
            throw Failure(description: "expected a custody refusal")
        }
        func custFloor(_ v: Any?) -> CustodyFloor? {
            guard let f = v as? [String: Any] else { return nil }
            return CustodyFloor(hostTrustGen: u(f["host_trust_gen"]), epoch: u(f["epoch"]), bodyHash: s(f["body_hash"]))
        }
        func custRequest(_ name: String) -> [String: Any] { a(cust["requests"]).map(o).first { s($0["name"]) == name }! }
        func custGrant(_ name: String) -> [String: Any] { a(cust["grants"]).map(o).first { s($0["name"]) == name }! }
        func parsed(_ text: String) throws -> Any { try JSONSerialization.jsonObject(with: utf8(text), options: [.fragmentsAllowed]) }
        let custCheckNow: UInt64 = 1793264160000
        check("custody: the custodians and standings at every head") {
            for (head, log) in custLogs {
                try eq(log.head().hash, s(o(o(cust["heads"])[String(head)])["hash"]), "head \(head)")
                guard let want = o(cust["custodians"])[String(head)] else { continue }
                try eq(custodyCustodians(log: log).map { $0.deviceId }, a(want).map(s), "custodians at \(head)")
            }
            try eq(custodyStanding(log: custLogs[13]!, deviceId: "dev-desk"), .notP256)
            try eq(custodyStanding(log: custLogs[13]!, deviceId: "dev-newmac"), .custodian)
            try eq(custodyReadLabel(), "astation-custody-read-v1")
            try eq(rowsRequestLabel(), "astation-rows-request-v1")
            try eq(hostUnlockedLabel(), "astation-host-unlocked-v1")
        }
        check("custody: every object reads with its derived values") {
            var read = 0
            for (name, d) in custDetails {
                if d.isEmpty || name == "plaintext-31" {
                    try eq(try custodyRefusal { _ = try custodyParse(objectJson: custObjects[name]!) }.0, "malformed", name)
                    continue
                }
                read += 1
                let info = try custodyParse(objectJson: custObjects[name]!)
                try eq(info.jcs, s(d["jcs"]), "\(name): jcs")
                try eq(hex(try signedObjectInfo(json: custObjects[name]!).signingInput) == s(d["signing_input"]),
                    name != "edited-after-signing" && name != "push-hint-label", "\(name): signing input")
                let sealInfo = hex(try custodySealInfo(rotation: info.body.rotation, custodian: info.body.custodian))
                try eq(sealInfo == s(d["info"]), name != "other-info" && name != "edited-after-signing", "\(name): info")
                try eq(try custodyKeyCheck(rotation: info.body.rotation, storageKey: unhex(s(d["storage_key"]))) == info.body.keyCheck,
                    name != "key-check-other" && name != "edited-after-signing", "\(name): key_check")
                try eq(custodySealedHash(enc: info.enc, ct: info.ct) == info.body.sealedHash, name != "sealed-hash-other", "\(name): sealed_hash")
                try eq(custodySlotOf(objectJson: custObjects[name]!), CustodySlot(hostId: info.body.rotation.hostId, deviceId: info.body.custodian.deviceId))
            }
            try eq(read, 32)
        }
        check("custody: every read in two phases and through the provider") {
            var accepted = 0
            for c in a(cust["reads"]).map(o) {
                let name = s(c["name"])
                let reader = s(c["reader"])
                let log = custLog(c["head"])
                let floor = custFloor(c["floor"])
                let now = custodianNow(wallMs: u(c["custodian_now"]), highWaterMs: 0)
                let object = custObjects[s(c["object"])]!
                let expect = o(c["expect"])
                func outcome(_ f: () throws -> CustodyOpened) throws -> String {
                    do {
                        let opened = try f()
                        try eq(hex(opened.storageKey), s(expect["storage_key"]), name)
                        try eq(opened.floor, custFloor(expect["floor_after"])!, name)
                        return "accepted"
                    } catch let e as AtemError {
                        guard case let .Custody(code, _, _) = e else { throw e }
                        return code
                    }
                }
                let phased = try outcome {
                    let checked = try custodyCheckCopy(log: log, objectJson: object, reader: reader, floor: floor, nowMs: now)
                    return try checked.finishOpen(opened: try custOpen("\(reader)/enc", checked.enc(), checked.ct(), checked.info()))
                }
                let through = try outcome {
                    try custodyReadCopy(provider: custProvider, log: log, objectJson: object, reader: reader, floor: floor, nowMs: now, encKeyId: "\(reader)/enc")
                }
                try eq(phased, s(expect["outcome"]), "\(name): two phases")
                try eq(through, s(expect["outcome"]), "\(name): through the provider")
                if phased == "accepted" { accepted += 1 }
            }
            try eq(accepted, 10)
            let first = o(a(cust["reads"])[0])
            try eq(try custodyRefusal {
                _ = try custodyReadCopy(provider: custProvider, log: custLog(first["head"]), objectJson: custObjects[s(first["object"])]!,
                    reader: "dev-mac", floor: nil, nowMs: u(first["custodian_now"]), encKeyId: "no such key")
            }.0, "unavailable")
        }
        check("custody: every bridge") {
            let now = u(o(a(cust["reads"])[0])["custodian_now"])
            for c in a(cust["bridges"]).map(o) {
                let expect = o(c["expect"])
                do {
                    let floor = try custodyCheckBridge(log: custLog(c["head"]), objectJson: custObjects[s(c["object"])]!, handing: s(c["handing"]),
                        receiver: s(c["receiver"]), floor: nil, nowMs: now, storageKey: unhex(s(c["storage_key"])))
                    try eq(s(expect["outcome"]), "accepted", s(c["name"]))
                    try eq(floor, custFloor(expect["floor_after"])!, s(c["name"]))
                } catch let e as AtemError {
                    guard case let .Custody(code, _, _) = e else { throw e }
                    try eq(code, s(expect["outcome"]), s(c["name"]))
                }
            }
        }
        check("custody: every Station sequence, and what the Station keeps") {
            var puts = 0
            var outcomes = Set<String>()
            for seq in a(cust["station"]).map(o) {
                // The Station's slots hold bytes, as the core takes them.
                var slots: [CustodySlot: Data] = [:]
                for step in a(seq["steps"]).map(o) {
                    let log = custLog(step["head"])
                    for (slot, copy) in Array(slots) where !custodyStationKeeps(slot: slot, copy: copy, log: log) {
                        slots[slot] = nil
                    }
                    let object = custObjects[s(step["put"])]!
                    let held = custodySlotOf(objectJson: object).flatMap { slots[$0] }
                    let answer = custodyPutCheck(objectJson: object, linkHost: s(step["link_host"]), log: log, slot: held)
                    if answer.outcome == "stored" { slots[answer.slot!] = utf8(object) }
                    let expect = o(step["expect"])
                    let stored = answer.stored.map { String(decoding: $0, as: UTF8.self) }
                    try eq(answer.outcome, s(expect["outcome"]), "\(s(seq["name"])) \(puts)")
                    try eq(stored, (expect["stored"] as? String).map { custObjects[$0]! }, "\(s(seq["name"])) \(puts)")
                    let id = "5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d"
                    let frame = try relayCustodyPutAnswer(requestId: id, answer: answer)
                    try eq(frame, try relayCustodyPutResult(requestId: id, outcome: answer.outcome, storedJson: stored))
                    try eq(try relayDecodeToHost(message: frame), .custodyPutResult(requestId: id, outcome: answer.outcome, storedJson: stored))
                    outcomes.insert(answer.outcome)
                    puts += 1
                }
            }
            try eq(puts, 38)
            try eq(outcomes.count, 15)
            for c in a(cust["station_keeps"]).map(o) {
                let object = custObjects[s(c["copy"])]!
                let slot = custodySlotOf(objectJson: object)!
                for (head, kept) in o(c["kept_at"]) {
                    try eq(custodyStationKeeps(slot: slot, copy: utf8(object), log: custLogs[UInt64(head)!]!), kept as! Bool, "\(s(c["copy"])) at \(head)")
                }
            }
            // A slot whose bytes aren't UTF-8 counts as empty: the put replaces it.
            let replaced = custodyPutCheck(objectJson: custObjects["e1-dev-mac"]!, linkHost: "host-a", log: custLogs[6]!,
                slot: Data([0xff, 0xfe, 0x7b, 0x80]))
            try eq(replaced.outcome, "stored")
            try eq(replaced.slotUnreadable, true)
        }
        check("custody: the custody file's unlock hints") {
            let at7 = custLogs[7]!
            let book = PushHintBook()
            var opens: [String] = []
            for c in a(cust["unlock_hints"]).map(o) {
                let object = o(c["object"])
                let json = js(object)
                let created = u(o(object["body"])["created_at"])
                _ = try verifyUnlockHint(hintJson: json, log: at7, nowMs: created, verifier: .relay)
                let hint = try verifyUnlockHint(hintJson: json, log: at7, nowMs: created, verifier: .client)
                try hint.checkSealed()
                try eq(hex(try signedObjectInfo(json: json).signingInput), s(o(c["details"])["signing_input"]))
                try eq(hint.unlock().unlockId, s(o(object["body"])["unlock_id"]))
                try eq(try book.offerUnlock(hint: hint), .accepted)
                switch hint.state() {
                case let .open(deviceId, _, _):
                    let plain = try hint.open(provider: custProvider, encKeyId: "\(deviceId)/enc", deviceId: deviceId)
                    try eq("{\"request_hash\":\"\(plain.requestHash)\"}", s(o(c["details"])["plain_jcs"]))
                    opens.append(deviceId)
                case let .resolved(reason, _):
                    try eq(reason, .granted)
                    try eq(try book.isUnlockResolved(unlock: hint.unlock()), true)
                }
            }
            try eq(opens, custodyCustodians(log: at7).map { $0.deviceId })
        }
        check("custody: the requests and every request check (its denial)") {
            for r in a(cust["requests"]).map(o) {
                let statement = unhex(s(r["statement"]))
                try eq(unlockRequestHash(statement: statement), s(r["request_hash"]))
                try eq(try unlockRequestParse(statement: statement).ticket, "")
            }
            for c in a(cust["request_checks"]).map(o) {
                let name = s(c["name"])
                let r = custRequest(s(c["request"]))
                let mode: UnlockMode = s(c["mode"]) == "prompt" ? .prompt : .stale
                let now = custodianNow(wallMs: u(c["custodian_wall"]), highWaterMs: u(c["custodian_high_water"]))
                let expect = o(c["expect"])
                do {
                    let checked = try unlockCheckRequest(log: custLog(c["head"]), custodian: s(c["custodian"]), heldJson: custObjects[s(c["held"])]!,
                        statement: unhex(s(r["statement"])), signature: unhex(s(r["signature"])), nowMs: now, mode: mode)
                    switch checked.verdict() {
                    case .prompt:
                        try eq("prompt", s(expect["outcome"]), name)
                    case .autoRelease:
                        try eq("auto_release", s(expect["outcome"]), name)
                    case let .staleKeyPrompt(staleKey):
                        try eq("stale_key_prompt", s(expect["outcome"]), name)
                        try eq(staleKey.days, u(expect["days"]), name)
                        try eq(staleKey.host, s(expect["host"]), name)
                        try eq(staleKey.date, s(expect["date"]), name)
                        try eq(staleKey.text, s(expect["text"]), name)
                    }
                    try eq(checked.confirmations().map { $0 == .fresh ? "fresh" : "stale_key" }, a(expect["confirmations"]).map(s), name)
                } catch let e as AtemError {
                    guard case let .Custody(code, detail, denied) = e else { throw e }
                    try eq(code, s(expect["outcome"]), name)
                    guard let denied = denied else { throw Failure(description: "\(name): a denial") }
                    try eq(denied.reason, detail, name)
                    let held = (expect["held"] as? [String: Any]).map { UnlockHeldKid(storageKid: s($0["storage_kid"]), epoch: u($0["epoch"])) }
                    try eq(denied.held, held, name)
                    _ = try unlockAnswerMessage(id: "aaaaaaaa-0000-4000-8000-0000000000d3", unlockId: "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b",
                        body: .denied(denied: denied))
                }
            }
        }
        check("custody: the release logs") {
            for c in a(cust["release_logs"]).map(o) {
                let log = a(c["log"]).map(o).map {
                    UnlockReleased(hostTrustGen: u($0["host_trust_gen"]), epoch: u($0["epoch"]), storageKid: s($0["storage_kid"]),
                        createdAt: u($0["created_at"]), releasedAt: u($0["released_at"]))
                }
                let alarm = try unlockReleaseAlarm(log: log, newerJson: custObjects[s(c["read"])]!)
                let expect = o(c["expect"])
                try eq(alarm != nil, expect["alarm"] as! Bool, s(c["name"]))
                if let alarm = alarm {
                    try eq(alarm.released, s(expect["released"]), s(c["name"]))
                    try eq(alarm.text, s(expect["text"]), s(c["name"]))
                }
            }
        }
        check("custody: every grant's wire and statement, and every grant check") {
            for g in a(cust["grants"]).map(o) {
                let name = s(g["name"])
                let d = o(g["details"])
                let wire = try unlockGrantFromJson(json: js(g["wire"]!))
                try eq(hex(wire.statement), s(d["statement"]), name)
                try eq(canon(try parsed(try unlockGrantToJson(grant: wire))), canon(g["wire"]!), name)
                do {
                    try eq(try unlockGrantParse(statement: wire.statement).sealedHash == s(d["sealed_hash"]), name != "other-sealed-hash", name)
                } catch let e as AtemError {
                    guard case let .Custody(code, _, _) = e else { throw e }
                    try eq(code, "malformed", name)
                    try eq(name == "v1" || name == "extra-field", true, name)
                }
            }
            for c in a(cust["grant_checks"]).map(o) {
                let name = s(c["name"])
                let expect = o(c["expect"])
                do {
                    let checked = try unlockCheckGrant(log: custLog(c["host_head"]), grant: try unlockGrantFromJson(json: js(custGrant(s(c["grant"]))["wire"]!)),
                        request: unhex(s(custRequest(s(c["request"]))["statement"])), accountId: "acct-test-1", deviceId: "host-a")
                    let opened = try custOpen("E", checked.encappedKey(), checked.ciphertext(), checked.info())
                    try eq(hex(try checked.finishOpen(opened: opened)), s(expect["storage_key"]), name)
                    try eq(s(expect["outcome"]), "accepted", name)
                } catch let e as AtemError {
                    guard case let .Custody(code, _, _) = e else { throw e }
                    try eq(code, s(expect["outcome"]), name)
                }
            }
        }
        check("custody: a custodian's grant (purpose UnlockGrant, finished after the prompt)") {
            let r = custRequest("for-epoch-2")
            let statement = unhex(s(r["statement"]))
            let at7 = custLogs[7]!
            let key = Data(repeating: 0xf2, count: 32)
            for custodian in ["dev-mac", "dev-phone"] {
                let checked = try unlockCheckRequest(log: at7, custodian: custodian, heldJson: custObjects["e2-\(custodian)"]!, statement: statement,
                    signature: unhex(s(r["signature"])), nowMs: custCheckNow, mode: .prompt)
                let request = try UnlockGrantRequest(log: at7, checked: checked, storageKey: key, nowMs: custCheckNow, keyId: custodian)
                let sr = request.signRequest()
                try eq(sr.purpose, .unlockGrant, "purpose")
                try eq(sr.freshConfirmation, true, "a fresh confirmation")
                try eq(sr.label, "atem-unlock-grant-v2")
                try eq(hex(sr.input), hex(request.statementBytes()))
                try eq(a(o(try parsed(sr.bodyJson!))["confirmations"]).map(s), ["fresh"])
                try eq(request.confirmations(), [.fresh])
                let signature = try custProvider.sign(request: sr)
                try eq(try custodyRefusal { _ = try request.finish(signature: signature, confirmed: [], log: at7, nowMs: custCheckNow) }.0, "confirmations")
                let late = try custodyRefusal { _ = try request.finish(signature: signature, confirmed: [.fresh], log: at7, nowMs: custCheckNow + 310000) }
                try eq(late.0, "time")
                try eq(late.2?.code, UnlockDeniedCode.time)
                let wire = try signUnlockGrant(provider: custProvider, request: request, confirmed: [.fresh], log: at7, clock: FixedCustodianClock(custCheckNow))
                let accepted = try unlockCheckGrant(log: at7, grant: wire, request: statement, accountId: "acct-test-1", deviceId: "host-a")
                try eq(accepted.signer(), custodian)
                try eq(hex(try accepted.finishOpen(opened: try custOpen("E", accepted.encappedKey(), accepted.ciphertext(), accepted.info()))),
                    String(repeating: "f2", count: 32))
                // From the vector's ikm_e, finished with its signature.
                let g = custGrant("by-\(custodian)")
                let again = try UnlockGrantRequest.withIkm(log: at7, checked: checked, storageKey: key, nowMs: custCheckNow, keyId: custodian,
                    ikmE: unhex(s(o(g["details"])["ikm_e"])))
                let built = try again.finish(signature: unhex(s(o(g["details"])["signature"])), confirmed: [.fresh], log: at7, nowMs: custCheckNow)
                try eq(canon(try parsed(try unlockGrantToJson(grant: built))), canon(g["wire"]!))
            }
        }
        check("custody: the custody_put frames") {
            let frames = o(try load("r9-vectors-station-calls")["custody"])
            for c in a(frames["calls"]).map(o) {
                let f = o(c["fields"])
                let wire = s(c["wire"])
                if s(c["op"]) == "custody_put" {
                    try eq(canon(try parsed(try relayCustodyPut(requestId: s(f["request_id"]), objectJson: js(f["object"]!)))), canon(try parsed(wire)), s(c["name"]))
                    guard case let .custodyPut(_, objectJson) = try relayDecodeToStation(message: wire) else { throw Failure(description: s(c["name"])) }
                    try eq(canon(try parsed(objectJson)), canon(f["object"]!), s(c["name"]))
                    try throwsCode("wrong_message") { _ = try relayDecodeToHost(message: wire) }
                } else {
                    let stored = f["stored"].map { js($0) }
                    try eq(canon(try parsed(try relayCustodyPutResult(requestId: s(f["request_id"]), outcome: s(f["outcome"]), storedJson: stored))),
                        canon(try parsed(wire)), s(c["name"]))
                    guard case let .custodyPutResult(_, outcome, storedJson) = try relayDecodeToHost(message: wire) else { throw Failure(description: s(c["name"])) }
                    try eq(outcome, s(f["outcome"]), s(c["name"]))
                    try eq(storedJson.map { canon(try! parsed($0)) }, f["stored"].map { canon($0) }, s(c["name"]))
                    try throwsCode("wrong_message") { _ = try relayDecodeToStation(message: wire) }
                }
            }
            for c in a(frames["invalid"]).map(o) {
                var wire = c["wire"] as? String ?? ""
                if let fill = c["wire_fill"] as? [String: Any] {
                    wire = s(fill["prefix"]) + String(repeating: s(fill["fill"]), count: Int(u(fill["count"]))) + s(fill["suffix"])
                }
                try throwsCode(s(c["code"])) {
                    if s(c["reader"]) == "to_station" { _ = try relayDecodeToStation(message: wire) } else { _ = try relayDecodeToHost(message: wire) }
                }
            }
            for c in a(frames["matching"]).map(o) {
                for (put, want) in zip(a(c["calls"]).map(s), a(c["verdicts"]).map(s)) {
                    try eq(try relayCustodyPutResultAnswers(put: put, result: s(c["result"])) ? "answers" : "request_id", want, s(c["name"]))
                }
            }
        }
        check("unlock hints: verify, open, acks, refusals, sequences and the other kinds") {
            let hints = a(push["unlock_requested"]).map(o)
            let details = a(push["unlock_requested_details"]).map(o)
            let nowU = u(push["verifier_now"])
            let store = SoftwareKeyStore()
            for device in ["dev-mac", "dev-phone"] { try store.insertX25519(keyId: "\(device)/enc", secret: unhex(s(secrets[device]))) }
            let provider = store.provider()
            var acks: [String] = []
            for (i, h) in hints.enumerated() {
                let hint = try verifyUnlockHint(hintJson: js(h), log: logL(), nowMs: nowU, verifier: .client)
                _ = try verifyUnlockHint(hintJson: js(h), log: logL(), nowMs: nowU, verifier: .relay)
                try hint.checkSealed()
                try eq(canon(try parsed(hint.ackJson())), canon(a(push["unlock_requested_acks"])[i]))
                acks.append(hint.ackJson())
                if case let .open(deviceId, _, _) = hint.state() {
                    let plain = try hint.open(provider: provider, encKeyId: "\(deviceId)/enc", deviceId: deviceId)
                    try eq("{\"request_hash\":\"\(plain.requestHash)\"}", s(details[i]["plain_jcs"]))
                    let other = deviceId == "dev-mac" ? "dev-phone" : "dev-mac"
                    try throwsCode("malformed") { _ = try hint.open(provider: provider, encKeyId: "\(other)/enc", deviceId: other) }
                }
            }
            try eq(try parsePushAck(messageJson: pushAckMessage(acks: acks)), acks)
            for c in a(push["unlock_requested_invalid_acks"]).map(o) {
                try throwsCode("malformed") { _ = try pushAckMessage(acks: [js(c["ack"]!)]) }
            }
            for c in a(push["unlock_requested_invalid"]).map(o) {
                for field in ["client", "relay"] {
                    let v: PushVerifier = field == "client" ? .client : .relay
                    let at = u(c["now"])
                    let book = PushHintBook()
                    for i in a(c["book"]) { _ = try book.offerUnlock(hint: verifyUnlockHint(hintJson: js(hints[Int(u(i))]), log: logL(), nowMs: at, verifier: v)) }
                    var got = "accepted"
                    do {
                        _ = try book.offerUnlock(hint: verifyUnlockHint(hintJson: js(c["hint"]!), log: logL(), nowMs: at, verifier: v))
                    } catch let e as AtemError {
                        got = codeOf(e).0
                    }
                    try eq(got, s(c[field]), "\(s(c["name"])) (\(field))")
                }
            }
            for seq in a(push["unlock_requested_sequences"]).map(o) {
                let book = PushHintBook()
                var verdicts: [String] = []
                for i in a(seq["hints"]) {
                    switch try book.offerUnlock(hint: verifyUnlockHint(hintJson: js(hints[Int(u(i))]), log: logL(), nowMs: nowU, verifier: .relay)) {
                    case .accepted: verdicts.append("accepted")
                    case .idempotent: verdicts.append("idempotent")
                    case .ignoredAfterResolved: verdicts.append("ignored_after_resolved")
                    }
                }
                try eq(verdicts, a(seq["verdicts"]).map(s), s(seq["name"]))
            }
            for c in a(push["unlock_cross_kind"]).map(o) {
                let source = push[s(c["from"])]!
                let hint: Any = c["index"] != nil ? a(source)[Int(u(c["index"]))] : source
                try throwsCode(s(c["code"])) {
                    if s(c["verifier"]) == "unlock" { _ = try verifyUnlockHint(hintJson: js(hint), log: logL(), nowMs: nowU, verifier: .client) } else { _ = try verifyPushHint(hintJson: js(hint), log: logL(), nowMs: nowU, verifier: .client) }
                }
            }
        }
        check("unlock ops: every message read or refused, and the resend digests") {
            for c in a(push["unlock_ops"]).map(o) {
                let message = js(c["message"]!)
                var ok = true
                do {
                    switch s(c["op"]) {
                    case "unlock_get": _ = try unlockGetRead(messageJson: message)
                    case "unlock_answer": _ = try unlockAnswerRead(messageJson: message)
                    case "unlock_pending": _ = try unlockPendingRead(messageJson: message)
                    default: _ = try unlockResultRead(messageJson: message)
                    }
                } catch let e as AtemError {
                    try eq(codeOf(e).0, "malformed", s(c["name"]))
                    ok = false
                }
                try eq(ok, c["valid"] as! Bool, s(c["name"]))
            }
            for c in a(push["unlock_same_answers"]).map(o) {
                let a1 = try unlockAnswerRead(messageJson: js(c["a"]!))
                let b1 = try unlockAnswerRead(messageJson: (c["b_raw"] as? String) ?? js(c["b"]!))
                try eq(a1.digest, s(c["a_digest_hex"]), s(c["name"]))
                try eq(a1.digest == b1.digest, c["same"] as! Bool, s(c["name"]))
            }
            try eq(unlockAllowed(features: ["host.unlock"]), true)
            try eq(unlockAllowed(features: []), false)
        }


        // K rotation v2 (#234) over designs/protocol/fixtures/keys/keys-v1.json
        // and r9-vectors-push-hint's key part: the same checks as Kotlin and
        // JS (the software store signs with RFC 6979, so its signatures are
        // the vectors').
        let kv = try load("keys/keys-v1")
        let kvInputs = o(kv["inputs"])
        let kvChain = a(kv["chain"]).map { js(o($0)["entry"]!) }
        var kvLogs: [Int: MembershipLog] = [:]
        for h in 6...kvChain.count {
            kvLogs[h] = try MembershipLog.verify(accountId: s(kvInputs["account_id"]), genesisHash: s(kvInputs["genesis_hash"]),
                entries: Array(kvChain[0..<h]), now: HostClock(wallMs: u(kvInputs["judge_now"]), monoMs: 1000, bootId: "boot-1"))
        }
        let kvStore = SoftwareKeyStore()
        for (name, k) in o(kvInputs["keys"]) {
            let k = o(k)
            if (k["auth_alg"] as? String) == "p256" { try kvStore.insertP256(keyId: name, secret: unhex(s(k["auth_secret"]))) }
        }
        let kvProvider = kvStore.provider()
        func kvRecord(_ name: String) -> [String: Any] {
            (a(kv["statements"]) + a(kv["grants"])).map(o).first { s($0["name"]) == name }!
        }
        let kvHost = KeyHost(deviceId: s(o(kvInputs["host"])["device_id"]), devicePub: unhex(s(o(kvInputs["host"])["device_pub"])))
        func kvK(_ kid: String) -> Data { unhex(s(o(o(kvInputs["k"])[kid])["secret"])) }
        func kvParsed(_ text: String) throws -> Any { try JSONSerialization.jsonObject(with: utf8(text), options: [.fragmentsAllowed]) }
        let kid1 = "b982533d"
        let kid2 = "7a3c9e10"
        let keyOps = o(kv["key_ops"])
        check("keys: the order at each head") {
            for h in a(kv["heads"]).map(o) {
                let seq = Int(u(h["seq"]))
                try eq(keyCurrentKid(log: kvLogs[seq]!), h["current_kid"] as? String, "head \(seq)")
                try eq(keyListedKids(log: kvLogs[seq]!), a(h["listed"]).map(s), "head \(seq)")
            }
        }
        check("keys: a manager's states are the vectors (purpose KeyState, routine)") {
            let cases: [(String, Int, String, KeyModeKind, String)] = [
                ("S1", 8, "dev-mac", .enabling, kid1), ("S2", 8, "dev-mac", .on, kid1), ("S4", 11, "dev-mac", .enabling, kid2),
                ("S5", 11, "dev-mac", .on, kid2), ("S6", 11, "dev-laptop", .enabling, kid2),
            ]
            for (name, head, signer, mode, kid) in cases {
                let request = try keyStateRequest(log: kvLogs[head]!, signer: signer, mode: mode, kid: kid)
                let sr = request.signingRequest(keyId: signer)
                try eq(sr.purpose, .keyState, name)
                try eq(sr.freshConfirmation, false, name)
                try eq(sr.label, "atem-account-state-v2")
                try eq(hex(sr.input), hex(request.statementBytes()))
                guard case let .state(state) = try signKeyStatement(provider: kvProvider, keyId: signer, request: request) else {
                    throw Failure(description: "\(name): a state")
                }
                let r = kvRecord(name)
                try eq(hex(state.statement), s(r["statement_hex"]), name)
                try eq(hex(state.signature), s(r["signature_hex"]), name)
                try eq(canon(try kvParsed(keyStateToJson(state: state))), canon(r["wire"]!), name)
                try eq(try keyStateParse(statement: state.statement).signer, signer)
            }
        }
        check("keys: a manager's grants (purpose KeyGrant, routine) name this host and kid; with the vectors' ephemeral, the vectors' bytes") {
            let request = try keyGrantRequest(log: kvLogs[11]!, signer: "dev-mac", host: kvHost, kid: kid2, key: kvK(kid2))
            let sr = request.signingRequest(keyId: "dev-mac")
            try eq(sr.purpose, .keyGrant)
            try eq(sr.freshConfirmation, false)
            guard case let .grant(grant) = try signKeyStatement(provider: kvProvider, keyId: "dev-mac", request: request) else {
                throw Failure(description: "a grant")
            }
            let fields = try keyGrantParse(statement: grant.statement)
            try eq(fields.deviceId, "host-a")
            try eq(fields.kid, kid2)
            try eq(try keyGrantFromJson(json: keyGrantToJson(grant: grant)).statement, grant.statement)
            let cases: [(String, Int, String, String)] = [("G1", 8, "dev-mac", kid1), ("G2", 11, "dev-mac", kid2), ("G3", 11, "dev-laptop", kid2)]
            for (name, head, signer, kid) in cases {
                let r = kvRecord(name)
                let again = try keyGrantRequestWithIkm(log: kvLogs[head]!, signer: signer, host: kvHost, kid: kid, key: kvK(kid), ikmE: unhex(s(r["ikmE_hex"])))
                guard case let .grant(g) = try signKeyStatement(provider: kvProvider, keyId: signer, request: again) else {
                    throw Failure(description: "\(name): a grant")
                }
                try eq(canon(try kvParsed(keyGrantToJson(grant: g))), canon(r["wire"]!), name)
                try eq(hex(try keyGrantInfo(account: "acct-test-1", deviceId: "host-a", devicePub: kvHost.devicePub, kid: kid)), s(r["info_hex"]), name)
            }
        }
        check("keys: the builders refuse before signing as a host would") {
            let at11 = kvLogs[11]!
            try throwsCode("not_current_kid") { _ = try keyStateRequest(log: at11, signer: "dev-mac", mode: .on, kid: kid1) }
            try throwsCode("kid_not_listed") { _ = try keyStateRequest(log: at11, signer: "dev-mac", mode: .on, kid: "00000000") }
            try throwsCode("signer_not_manager") { _ = try keyStateRequest(log: at11, signer: "dev-phone", mode: .on, kid: kid2) }
            try throwsCode("signer_not_p256") { _ = try keyStateRequest(log: at11, signer: "dev-desk", mode: .on, kid: kid2) }
            try throwsCode("signer_unknown") { _ = try keyStateRequest(log: at11, signer: "dev-nobody", mode: .on, kid: kid2) }
            try throwsCode("mismatch") {
                _ = try keyGrantRequest(log: at11, signer: "dev-mac", host: KeyHost(deviceId: "host-b", devicePub: kvHost.devicePub), kid: kid2, key: kvK(kid2))
            }
        }
        check("keys: every state judged at every head") {
            var judged = 0
            for j in a(kv["judgements"]).map(o) {
                guard s(j["kind"]) == "state", let head = j["head"] as? NSNumber, !(j["head"] is String) else { continue }
                let r = kvRecord(s(j["item"]))
                var got: String? = nil
                do {
                    _ = try keyCheckState(log: kvLogs[head.intValue]!, statement: unhex(s(r["statement_hex"])), signature: unhex(s(r["signature_hex"])))
                } catch let e as AtemError {
                    got = codeOf(e).0
                }
                try eq(got, j["code"] as? String, "\(s(j["item"])) at \(head)")
                judged += 1
            }
            try eq(judged > 100, true)
        }
        check("keys: the host.keys messages read or refused") {
            for c in a(keyOps["key_info"]).map(o) {
                var ok = true
                do { _ = try keyInfoRead(messageJson: s(c["text"])) } catch { ok = false }
                try eq(ok, c["valid"] as! Bool, "key_info \(s(c["name"]))")
            }
            for c in a(keyOps["key_put_result"]).map(o) {
                var ok = true
                do { _ = try keyPutResultRead(messageJson: s(c["text"])) } catch { ok = false }
                try eq(ok, c["valid"] as! Bool, "key_put_result \(s(c["name"]))")
            }
            let id = "aaaaaaaa-0000-4000-8000-0000000000f1"
            try eq(canon(try kvParsed(keyGetMessage(id: id))), canon(try kvParsed(s(o(a(keyOps["key_get"])[0])["text"]))))
            let r4 = kvRecord("S4")
            let state = KeySignedState(statement: unhex(s(r4["statement_hex"])), signature: unhex(s(r4["signature_hex"])))
            let g2 = try keyGrantFromJson(json: js(kvRecord("G2")["wire"]!))
            let g1 = try keyGrantFromJson(json: js(kvRecord("G1")["wire"]!))
            let both = a(keyOps["key_put"]).map(o).first { s($0["name"]) == "state_and_grants" }!
            try eq(canon(try kvParsed(keyPutMessage(id: id, state: state, grants: [g2, g1]))), canon(try kvParsed(s(both["text"]))))
            try throwsCode("malformed") { _ = try keyPutMessage(id: id, state: nil, grants: []) }
            try eq(keysAllowed(features: ["host.keys"]), true)
            try eq(keysAllowed(features: ["host.unlock"]), false)
            let onCase = a(keyOps["key_info"]).map(o).first { s($0["name"]) == "on_needed" }!
            let on = try keyInfoRead(messageJson: s(onCase["text"]))
            try eq(on.need, .on)
            let s4Hash = s(r4["state_hash"])
            try eq(try keyVerifyMigrationReport(key: kvK(kid2), account: "acct-test-1", deviceId: "host-a", kid: kid2, stateHash: s4Hash, report: on.migration!), true)
            try eq(try keyVerifyMigrationReport(key: kvK(kid1), account: "acct-test-1", deviceId: "host-a", kid: kid2, stateHash: s4Hash, report: on.migration!), false)
            try eq(try keyVerifyMigrationReport(key: kvK(kid2), account: "acct-test-1", deviceId: "host-a", kid: kid2, stateHash: s(kvRecord("S1")["state_hash"]), report: on.migration!), false)
            // `remaining` is bound by the proof: one with rows left checks with its own count only.
            var edited = on.migration!
            edited.remaining = 1
            try eq(try keyVerifyMigrationReport(key: kvK(kid2), account: "acct-test-1", deviceId: "host-a", kid: kid2, stateHash: s4Hash, report: edited), false)
            let leftCase = a(keyOps["key_info"]).map(o).first { s($0["name"]) == "migrating_with_rows_left" }!
            let left = try keyInfoRead(messageJson: s(leftCase["text"]))
            try eq(left.migration!.remaining, UInt64(37))
            try eq(try keyVerifyMigrationReport(key: kvK(kid2), account: "acct-test-1", deviceId: "host-a", kid: kid2, stateHash: s4Hash, report: left.migration!), true)
            try eq(keyInfoHost(info: on).deviceId, "host-a")
        }
        check("keys: the migration reports") {
            let reports = a(o(kv["migration_reports"])["reports"]).map(o)
            for r in reports {
                let made = try keyMigrationReport(key: kvK(s(r["kid"])), account: s(r["account"]), deviceId: s(r["device_id"]), kid: s(r["kid"]), stateHash: s(r["state_hash"]), remaining: u(r["remaining"]))
                try eq(made.keyProof, s(r["key_proof"]), s(r["name"]))
                try eq(made.remaining, u(r["remaining"]), s(r["name"]))
            }
            for c in a(o(kv["migration_reports"])["checks"]).map(o) {
                let r = reports.first { s($0["name"]) == s(c["report"]) }!
                let report = KeyMigrationReport(kid: s(r["kid"]), stateHash: s(r["state_hash"]), remaining: u(c["remaining"]), keyProof: s(r["key_proof"]))
                try eq(try keyVerifyMigrationReport(key: kvK(s(c["k_kid"])), account: s(c["account"]), deviceId: s(c["device_id"]), kid: s(c["kid"]), stateHash: s(c["state_hash"]), report: report), c["verified"] as! Bool)
            }
        }
        check("key_needed hints: verify, open, acks, refusals and the other kinds") {
            let hints = a(push["key_needed"]).map(o)
            let details = a(push["key_needed_details"]).map(o)
            let nowK = u(push["verifier_now"])
            let secrets = o(push["recipient_secrets"])
            let store = SoftwareKeyStore()
            for device in ["dev-mac", "dev-phone"] { try store.insertX25519(keyId: "\(device)/enc", secret: unhex(s(secrets[device]))) }
            let provider = store.provider()
            for (i, h) in hints.enumerated() {
                let hint = try verifyKeyHint(hintJson: js(h), log: logL(), nowMs: nowK, verifier: .client)
                _ = try verifyKeyHint(hintJson: js(h), log: logL(), nowMs: nowK, verifier: .relay)
                try hint.checkSealed()
                try eq(canon(try kvParsed(hint.ackJson())), canon(a(push["key_needed_acks"])[i]))
                if case let .open(deviceId, _, _) = hint.state() {
                    let plain = try hint.open(provider: provider, encKeyId: "\(deviceId)/enc", deviceId: deviceId)
                    let need: String
                    switch plain.need {
                    case .grant: need = "grant"
                    case .state: need = "state"
                    case .on: need = "on"
                    }
                    try eq("{\"kid\":\"\(plain.kid)\",\"need\":\"\(need)\"}", s(details[i]["plain_jcs"]))
                    let other = deviceId == "dev-mac" ? "dev-phone" : "dev-mac"
                    try throwsCode("malformed") { _ = try hint.open(provider: provider, encKeyId: "\(other)/enc", deviceId: other) }
                }
                try throwsCode("malformed") { _ = try verifyPushHint(hintJson: js(h), log: logL(), nowMs: nowK, verifier: .client) }
                try throwsCode("malformed") { _ = try verifyUnlockHint(hintJson: js(h), log: logL(), nowMs: nowK, verifier: .client) }
            }
            for c in a(push["key_needed_invalid"]).map(o) {
                for field in ["client", "relay"] {
                    let v: PushVerifier = field == "client" ? .client : .relay
                    let at = u(c["now"])
                    let book = PushHintBook()
                    for i in a(c["book"]) { _ = try book.offerKey(hint: verifyKeyHint(hintJson: js(hints[Int(u(i))]), log: logL(), nowMs: at, verifier: v)) }
                    var got = "accepted"
                    do {
                        _ = try book.offerKey(hint: verifyKeyHint(hintJson: js(c["hint"]!), log: logL(), nowMs: at, verifier: v))
                    } catch let e as AtemError {
                        got = codeOf(e).0
                    }
                    try eq(got, s(c[field]), "\(s(c["name"])) (\(field))")
                }
            }
            let book = PushHintBook()
            let open = try verifyKeyHint(hintJson: js(hints[0]), log: logL(), nowMs: nowK, verifier: .client)
            try eq(try book.offerKey(hint: open), .accepted)
            try eq(try book.offerKey(hint: verifyKeyHint(hintJson: js(hints[3]), log: logL(), nowMs: nowK, verifier: .client)), .accepted)
            try eq(try book.isKeyResolved(need: open.need()), true)
            try eq(try book.offerKey(hint: verifyKeyHint(hintJson: js(hints[1]), log: logL(), nowMs: nowK, verifier: .client)), .ignoredAfterResolved)
        }

        // Credential requests, lock states and automatic unlock over
        // designs/protocol/fixtures/credentials/cred-requests-v1.json
        // (designs/credentials.md "Requests", "Lock states", "Unlock"),
        // against the credentials vectors' device list with the file's own
        // hosts, and r9-vectors-push-hint's cred part.
        let cq = o(try decodeVectors(Data(contentsOf: credDir.appendingPathComponent("cred-requests-v1.json"))))
        let cqInputs = o(cq["inputs"])
        let cqNow = o(credList["now"])
        let cqLog = try MembershipLog.verify(accountId: s(credList["account_id"]), genesisHash: s(credList["genesis_hash"]),
            entries: (a(credList["entries"]) + a(cqInputs["entries"])).map { js($0) },
            now: HostClock(wallMs: u(cqNow["wall_ms"]), monoMs: u(cqNow["mono_ms"]), bootId: s(cqNow["boot_id"])))
        // What `read` makes of the case's JSON: its value, or nil once the
        // refusal's reason is the case's.
        func cqRead<T>(_ c: [String: Any], _ read: (String) throws -> T) throws -> T? {
            let expect = o(c["expect"])
            let got: T
            do {
                got = try read(s(c["json"]))
            } catch let e as AtemError {
                guard case let .Invalid(code, detail) = e else { throw e }
                try eq(code, "malformed", s(c["name"]))
                try eq(detail, expect["refused"] as? String, s(c["name"]))
                return nil
            }
            try eq(hlFlag(expect["accepted"]), true, s(c["name"]))
            return got
        }
        // The host's message is the case's but for its fresh id.
        func cqSame(_ c: [String: Any], _ message: String) throws {
            func parts(_ json: String) throws -> (String, String) {
                var m = o(try parsed(json))
                var data = o(m["data"])
                let id = s(data.removeValue(forKey: "id"))
                m["data"] = data
                return (canon(m), id)
            }
            let (got, want) = (try parts(message), try parts(s(c["json"])))
            try eq(got.0, want.0, s(c["name"]))
            try eq(got.1 != want.1, true, "a fresh id")
        }
        func cqProof(_ v: Any?) -> MachineProof {
            let p = o(v)
            switch s(p["kind"]) {
            case "secure_enclave": return .secureEnclave(sig: Data(base64Encoded: s(p["sig"]))!)
            case "tpm2": return .tpm2(sig: Data(base64Encoded: s(p["sig"]))!)
            default: return .fingerprint(value: s(p["value"]))
            }
        }
        check("credential requests: the access requests, read and written") {
            for c in a(cq["requests"]).map(o) {
                guard let request = try cqRead(c, { try credRequestRead(json: $0) }) else { continue }
                try eq(request.expiresAt - request.createdAt, 86400000, s(c["name"]))
                try eq(try credRequestJson(request: request), s(c["json"]), s(c["name"]))
            }
        }
        check("credential requests: the host.creds messages both ways") {
            let answers: [String: CredAnswer] = ["session": .session, "repo": .repo, "group": .group, "host": .host, "global": .global, "denied": .denied]
            for c in a(cq["messages"]).map(o) {
                if s(c["to"]) == "client" {
                    switch s(c["op"]) {
                    case "cred_requests_result":
                        guard let result = try cqRead(c, { try credRequestsResultRead(messageJson: $0) }) else { continue }
                        try cqSame(c, try credRequestsResultMessage(re: result.re, requests: result.requests))
                    case "cred_answer_result":
                        guard let result = try cqRead(c, { try credAnswerResultRead(messageJson: $0) }) else { continue }
                        try cqSame(c, try credAnswerResultMessage(re: result.re, requestId: result.requestId, outcome: result.outcome))
                    default:
                        guard let result = try cqRead(c, { try hostLockResultRead(messageJson: $0) }) else { continue }
                        try cqSame(c, try hostLockResultMessage(re: result.re, counter: result.counter))
                    }
                    continue
                }
                guard let request = try cqRead(c, { try credsRequestRead(messageJson: $0) }) else { continue }
                let data = o(o(try parsed(s(c["json"])))["data"])
                let id = s(data["id"])
                let want: CredsRequest
                switch s(data["op"]) {
                case "cred_requests": want = .credRequests(id: id)
                case "cred_answer": want = .credAnswer(id: id, requestId: s(data["request_id"]), answer: answers[s(data["answer"])]!)
                case "host_lock":
                    let lock = o(data["lock"])
                    want = .hostLock(id: id, lock: CredSigned(statement: Data(base64Encoded: s(lock["statement"]))!, signature: Data(base64Encoded: s(lock["signature"]))!))
                default: want = .unlockBegin(id: id)
                }
                try eq(request, want, s(c["name"]))
            }
        }
        check("unlock: what an unlock_pending says of itself") {
            for c in a(cq["asks"]).map(o) {
                guard let pending = try cqRead(c, { try unlockPendingRead(messageJson: $0) }) else { continue }
                let ask = o(o(o(try parsed(s(c["json"])))["data"])["ask"])
                let by: UnlockAskedBy
                switch s(ask["by"]) {
                case "auto": by = .auto
                case "person": by = .person
                default: by = .session(sessionId: s(ask["session_id"]))
                }
                let want = UnlockAsk(by: by, machine: ask["machine"].map { cqProof($0) })
                try eq(pending.ask, want, s(c["name"]))
                try cqSame(c, try unlockPendingMessage(re: pending.re, unlockId: pending.unlockId, request: pending.request, signature: pending.signature,
                    ask: pending.ask))
            }
        }
        check("unlock: the machine proofs") {
            for c in a(cq["machine_proofs"]).map(o) {
                let (host, requestHash) = (s(c["host_id"]), s(c["request_hash"]))
                let proof = cqProof(c["proof"])
                if let refused = o(c["expect"])["refused"] as? String {
                    try eq(try custodyRefusal { try verifyMachineProof(log: cqLog, hostId: host, requestHash: requestHash, proof: proof) }.0, refused,
                        s(c["name"]))
                } else {
                    try verifyMachineProof(log: cqLog, hostId: host, requestHash: requestHash, proof: proof)
                }
                guard let raw = c["key_signature"] as? String else { continue }
                try eq(hex(try machineProofInput(account: s(cqInputs["account"]), hostId: host, requestHash: requestHash)), s(c["input"]), s(c["name"]))
                // The hardware key's own signature has a high S; the proof's
                // is low.
                try eq(try machineProofSigned(kind: s(o(c["proof"])["kind"]), signature: unhex(raw)), proof, s(c["name"]))
            }
            try throwsCode("malformed") {
                try verifyMachineProof(log: cqLog, hostId: "host-tpm", requestHash: String(repeating: "ab", count: 32), proof: .tpm2(sig: Data(count: 63)))
            }
        }
        check("unlock: automatic unlock, and its grant that asks nobody") {
            let store = SoftwareKeyStore()
            let manager = a(hlInputs["signers"]).map(o).first { s($0["device_id"]) == "mgr-1" }!
            try store.insertP256(keyId: "mgr-1/auth", secret: unhex(s(manager["secret"])))
            let auto = o(cq["auto"])
            var released = 0
            for c in a(auto["cases"]).map(o) {
                let name = s(c["name"])
                let pending = try unlockPendingRead(messageJson: s(c["pending"]))
                let evidence = o(c["evidence"])
                let at = u(c["now"])
                let expect = o(c["expect"])
                let held = (c["held"] as? String).map { s(o(auto["copies"])[$0]) }
                let given = AutoUnlockEvidence(ownChannel: hlFlag(evidence["own_channel"]),
                    lock: (evidence["lock"] as? [String: Any]).map { StationLock.statement(signed: credSigned($0)) } ?? .hasNone,
                    highestSeen: try hlNumber(evidence["highest_seen"]),
                    sameNetwork: hlFlag(evidence["same_network"]), onlyLink: hlFlag(evidence["only_link"]))
                func run() throws -> AutoUnlock {
                    try unlockCheckRequestAuto(log: cqLog, custodian: s(c["custodian"]), heldJson: held, statement: pending.request,
                        signature: pending.signature, nowMs: at, ask: pending.ask, evidence: given)
                }
                if let refused = expect["refused"] as? String {
                    let refusal = try custodyRefusal { _ = try run() }
                    try eq(refusal.0, refused, name)
                    try eq(refusal.2 != nil, true, "\(name): the denial to send")
                    continue
                }
                switch try run() {
                case let .askPerson(condition, reason):
                    try eq(UInt64(condition), u(expect["condition"]), name)
                    try eq(reason, s(expect["reason"]), name)
                case let .release(checked):
                    try eq(hlFlag(expect["released"]), true, name)
                    guard case .autoRelease = checked.verdict() else { throw Failure(description: "\(name): not auto_release") }
                    try eq(checked.mode(), nil as UnlockMode?, name)
                    let request = try UnlockGrantRequest(log: cqLog, checked: checked, storageKey: unhex(s(auto["storage_key"])), nowMs: at,
                        keyId: "mgr-1/auth")
                    let sr = request.signRequest()
                    try eq(sr.purpose, .unlockGrantRoutine, name)
                    try eq(sr.freshConfirmation, false, name)
                    try eq(request.confirmations(), [], name)
                    let grant = try signUnlockGrant(provider: store.provider(), request: request, confirmed: [], log: cqLog, clock: FixedCustodianClock(at))
                    try eq(try unlockCheckGrant(log: cqLog, grant: grant, request: pending.request, accountId: s(cqInputs["account"]),
                        deviceId: "host-tpm").signer(), "mgr-1", name)
                    released += 1
                }
            }
            try eq(released, 4)
        }
        check("lock states: read and written") {
            let causes: [String: CredCause] = ["start": .start, "command": .command, "manager": .manager, "session_end": .sessionEnd,
                "removed": .removed, "grant": .grant]
            for c in a(cq["states"]).map(o) {
                guard let state = try cqRead(c, { try credStateRead(json: $0) }) else { continue }
                let wire = o(try parsed(s(c["json"])))
                let lock: LockState
                switch s(wire["state"]) {
                case "locked": lock = .locked
                case "unlocked": lock = .unlocked
                default: lock = .session(sessions: a(wire["sessions"]).map(s))
                }
                let defaults = a(wire["defaults"]).map(o).map { d -> HostDefault in
                    let scope: DefaultScope
                    if let groupId = d["group_id"] as? String { scope = .group(groupId: groupId) }
                    else if let sessionId = d["session_id"] as? String { scope = .session(sessionId: sessionId) }
                    else { scope = .host }
                    return HostDefault(service: s(d["service"]), reference: s(d["ref"]), scope: scope)
                }
                let tools = (wire["tools"] as? [String: Any]).map { HostTools(version: u($0["version"]), missing: credStrings($0["missing"])) }
                let want = CredState(state: lock, since: u(wire["since"]), cause: causes[s(wire["cause"])]!, by: wire["by"] as? String,
                    lock: u(wire["lock"]), defaults: defaults, tools: tools)
                try eq(state, want, s(c["name"]))
                try eq(try credStateJson(state: state), s(c["json"]), s(c["name"]))
            }
        }
        check("cred_requested hints: verify, open, acks, refusals and the other kinds") {
            let hints = a(push["cred_requested"]).map(o)
            let details = a(push["cred_requested_details"]).map(o)
            let at = u(push["verifier_now"])
            let reasons: [String: CredRequestReason] = ["approved": .approved, "denied": .denied, "ended": .ended]
            let secrets = o(push["recipient_secrets"])
            let store = SoftwareKeyStore()
            for device in ["dev-mac", "dev-phone"] { try store.insertX25519(keyId: "\(device)/enc", secret: unhex(s(secrets[device]))) }
            let provider = store.provider()
            func read(_ h: Any, _ now: UInt64, _ verifier: PushVerifier) throws -> CredRequestHint {
                try verifyCredRequestHint(hintJson: js(h), log: logL(), nowMs: now, verifier: verifier)
            }
            for (i, h) in hints.enumerated() {
                _ = try read(h, at, .relay)
                let hint = try read(h, at, .client)
                let body = o(h["body"])
                try hint.checkSealed()
                try eq(canon(try parsed(hint.ackJson())), canon(a(push["cred_requested_acks"])[i]))
                try eq(hint.expiresAt() - hint.createdAt(), 900000)
                try eq(hint.request().requestId, s(body["request_id"]))
                switch hint.state() {
                case let .open(deviceId, _, _):
                    let request = try hint.open(provider: provider, encKeyId: "\(deviceId)/enc", deviceId: deviceId)
                    try eq(try credRequestJson(request: request), s(details[i]["plain_jcs"]))
                    let other = deviceId == "dev-mac" ? "dev-phone" : "dev-mac"
                    try throwsCode("malformed") { _ = try hint.open(provider: provider, encKeyId: "\(other)/enc", deviceId: other) }
                case let .resolved(reason, resolvedAt):
                    try eq(reason, reasons[s(body["reason"])]!)
                    try eq(resolvedAt, u(body["resolved_at"]))
                }
                try throwsCode("malformed") { _ = try verifyPushHint(hintJson: js(h), log: logL(), nowMs: at, verifier: .client) }
                try throwsCode("malformed") { _ = try verifyUnlockHint(hintJson: js(h), log: logL(), nowMs: at, verifier: .client) }
                try throwsCode("malformed") { _ = try verifyKeyHint(hintJson: js(h), log: logL(), nowMs: at, verifier: .client) }
            }
            for c in a(push["cred_requested_invalid"]).map(o) {
                for field in ["client", "relay"] {
                    let v: PushVerifier = field == "client" ? .client : .relay
                    let then = u(c["now"])
                    let book = PushHintBook()
                    for i in a(c["book"]) { _ = try book.offerCredRequest(hint: read(hints[Int(u(i))], then, v)) }
                    var got = "accepted"
                    do {
                        _ = try book.offerCredRequest(hint: read(c["hint"]!, then, v))
                    } catch let e as AtemError {
                        got = codeOf(e).0
                    }
                    try eq(got, s(c[field]), "\(s(c["name"])) (\(field))")
                }
            }
            for c in a(push["cred_cross_kind"]).map(o) where s(c["verifier"]) == "cred" {
                try throwsCode(s(c["code"])) { _ = try read(a(push[s(c["from"])])[Int(u(c["index"]))], at, .client) }
            }
            for c in a(push["cred_requested_invalid_acks"]).map(o) {
                try throwsCode("malformed") { _ = try pushAckMessage(acks: [js(c["ack"]!)]) }
            }
            let book = PushHintBook()
            let about = try read(hints[0], at, .client).request()
            try eq(try book.offerCredRequest(hint: read(hints[0], at, .client)), .accepted)
            try eq(try book.offerCredRequest(hint: read(hints[0], at, .client)), .idempotent)
            try eq(try book.isCredRequestResolved(request: about), false)
            try eq(try book.offerCredRequest(hint: read(hints[3], at, .client)), .accepted)
            try eq(try book.isCredRequestResolved(request: about), true)
            try eq(try book.offerCredRequest(hint: read(hints[1], at, .client)), .ignoredAfterResolved)
        }

        // ----------------------- the field seal and a group's repos document
        let pr = try load("groups/group-repos-v1")
        let prKeys = o(o(pr["inputs"])["k"])
        func prK(_ kid: String) -> Data { unhex(s(o(prKeys[kid])["secret"])) }
        func prStrings(_ v: Any?) -> [String] { a(v).map { s($0) } }
        func fieldCode(_ f: () throws -> Void) throws -> String {
            do {
                try f()
            } catch let e as AtemError {
                if case let .Field(code, _) = e { return code }
                throw Failure(description: "not a field refusal: \(e)")
            }
            throw Failure(description: "expected a field refusal")
        }
        func reposRefusal(_ f: () throws -> Void) throws -> [String] {
            do {
                try f()
            } catch let e as AtemError {
                if case let .Repos(code, detail) = e { return [code, detail] }
                throw Failure(description: "not a repos refusal: \(e)")
            }
            throw Failure(description: "expected a repos refusal")
        }
        check("group repos: the field seals, both ways") {
            for c in a(pr["field_seals"]).map(o) {
                let (kid, key, record, field) = (s(c["kid"]), unhex(s(c["key"])), s(c["record"]), s(c["field"]))
                let plain = unhex(s(c["plain"]))
                try eq(try fieldSealWithNonce(kid: kid, accountKey: key, record: record, field: field, plain: plain, nonce: unhex(s(c["nonce"]))), s(c["text"]), s(c["name"]))
                let fresh = try fieldSeal(kid: kid, accountKey: key, record: record, field: field, plain: plain)
                for text in [s(c["text"]), fresh] {
                    try eq(try fieldOpen(kid: kid, accountKey: key, record: record, field: field, text: text), plain, s(c["name"]))
                    if !text.isEmpty { try eq(try fieldKid(text: text), kid) }
                }
            }
        }
        check("group repos: a field that doesn't open") {
            for c in a(pr["field_open_refused"]).map(o) {
                let kid = s(c["kid"])
                let got = try fieldCode { _ = try fieldOpen(kid: kid, accountKey: prK(kid), record: s(c["record"]), field: s(c["field"]), text: s(c["text"])) }
                try eq(got, s(c["code"]), s(c["name"]))
            }
            try eq(try fieldCode { _ = try fieldSeal(kid: "0123abcd", accountKey: Data(count: 31), record: "r", field: "f", plain: utf8("x")) }, "bad_key")
            try eq(try fieldCode { _ = try fieldSeal(kid: "0123ABCD", accountKey: Data(count: 32), record: "r", field: "f", plain: utf8("x")) }, "bad_kid")
        }
        check("group repos: documents built, read, hashed, sealed and opened") {
            for c in a(pr["documents"]).map(o) {
                let (id, bytes, name) = (s(c["group_id"]), utf8(s(c["document"])), s(c["name"]))
                let made = try groupReposBuildWithSalt(groupId: id, salt: unhex(s(c["salt"])), labels: prStrings(c["repos"]))
                try eq(made.document, bytes, name)
                try eq(made.groupId, id)
                try eq(made.repos, prStrings(c["keys"]))
                try eq(made.labels, prStrings(c["labels"]))
                try eq(made.reposHash, s(c["repos_hash"]))
                try eq(groupReposHash(document: bytes), s(c["repos_hash"]))
                let built = try groupReposBuild(groupId: id, labels: prStrings(c["repos"]))
                try eq([built.repos, built.labels], [prStrings(c["keys"]), prStrings(c["labels"])])
                try eq(built.reposHash != s(c["repos_hash"]), true, "a fresh salt")
                for (kid, value) in o(c["sealed"]) {
                    let sealed = o(value)
                    try eq(try groupReposSealWithNonce(kid: kid, accountKey: prK(kid), document: bytes, nonce: unhex(s(sealed["nonce"]))), s(sealed["text"]), name)
                    let fresh = try groupReposSeal(kid: kid, accountKey: prK(kid), document: bytes)
                    for text in [s(sealed["text"]), fresh] {
                        try eq(try groupReposOpen(kid: kid, accountKey: prK(kid), groupId: id, text: text), bytes, name)
                    }
                }
            }
            for c in a(pr["remotes"]).map(o) {
                let key = repoKeyOfRemote(url: s(c["remote"]))
                try eq(key ?? "", c["key"] as? String ?? "", s(c["remote"]))
                if let key {
                    let id = s(o(a(pr["documents"])[0])["group_id"])
                    try eq(try groupReposBuild(groupId: id, labels: [key]).repos, [key])
                }
            }
            for c in a(pr["reads"]).map(o) {
                let got = try groupReposRead(document: utf8(s(c["document"])))
                try eq(got.document, utf8(s(c["document"])), s(c["name"]))
                try eq(got.groupId, s(c["group_id"]))
                try eq([got.repos, got.labels], [prStrings(c["keys"]), prStrings(c["labels"])])
                try eq(got.reposHash, s(c["repos_hash"]))
            }
        }
        check("group repos: documents the builder and the reader refuse") {
            for c in a(pr["build_refused"]).map(o) {
                let got = try reposRefusal { _ = try groupReposBuildWithSalt(groupId: s(c["group_id"]), salt: unhex(s(c["salt"])), labels: prStrings(c["repos"])) }
                try eq(got, [s(c["code"]), s(c["reason"])], s(c["name"]))
            }
            for c in a(pr["read_refused"]).map(o) {
                let got = try reposRefusal { _ = try groupReposRead(document: utf8(s(c["document"]))) }
                try eq(got, [s(c["code"]), s(c["reason"])], s(c["name"]))
            }
            for c in a(pr["read_refused_bytes"]).map(o) {
                let got = try reposRefusal { _ = try groupReposRead(document: unhex(s(c["document_hex"]))) }
                try eq(got, [s(c["code"]), s(c["reason"])], s(c["name"]))
            }
            let padded = o(pr["padded"])
            for c in a(padded["cases"]).map(o) {
                var bytes = utf8(s(padded["document"]))
                bytes.append(Data(repeating: 0x20, count: Int(u(c["bytes"])) - bytes.count))
                try eq(groupReposHash(document: bytes), s(c["repos_hash"]))
                if let code = c["code"] as? String {
                    try eq(try reposRefusal { _ = try groupReposRead(document: bytes) }, [code, s(c["reason"])])
                } else {
                    try eq(try groupReposRead(document: bytes).reposHash, s(c["repos_hash"]))
                }
            }
        }
        check("group repos: an opened document accepted for its entry, in order") {
            for c in a(pr["acceptance"]).map(o) {
                let entry = o(c["entry"])
                func accept() throws -> GroupReposData {
                    try groupReposAccept(document: utf8(s(c["document"])), reposHash: s(entry["repos_hash"]), groupId: s(entry["id"]))
                }
                if let code = c["code"] as? String {
                    try eq(try reposRefusal { _ = try accept() }, [code, s(c["reason"])], s(c["name"]))
                } else {
                    try eq(try accept().reposHash, s(entry["repos_hash"]), s(c["name"]))
                }
            }
            try throwsCode("malformed") { _ = try groupReposAccept(document: utf8("{}"), reposHash: "AB", groupId: "") }
        }

        // session_groups of host-work/requests-v1.json (groups.md §4):
        // which groups match a session, and which one it belongs to.
        check("session groups: the matches and the session's group") {
            let section = o(requests["session_groups"])
            let groups = a(section["groups"]).map(o).map { p in
                GroupInfo(id: s(p["id"]), name: s(p["name"]), address: s(p["address"]), hosts: prStrings(p["hosts"]),
                    messaging: p["messaging"] as? Bool == true, reposHash: p["repos_hash"] as? String)
            }
            let documents = prStrings(section["documents"]).map { utf8($0) }
            let cases = a(section["cases"]).map(o)
            try eq(cases.count, 17)
            for c in cases {
                let matches = try matchingGroups(groups: groups, documents: documents, hostId: s(c["host_id"]), repoKey: c["repo_key"] as? String)
                try eq(matches.map { $0.id }, prStrings(c["matches"]), s(c["name"]))
                let group = try sessionGroup(matches: matches, named: c["named"] as? String)
                try eq(group?.id, c["group_id"] as? String, s(c["name"]))
            }
            try eq(try reposRefusal { _ = try matchingGroups(groups: groups, documents: [utf8("{}")], hostId: "h", repoKey: nil) }[0], "malformed")
        }

        // -------------------------------------- memory, skill and vault rows
        let rw = try load("rows/rows-v1")
        let rwKeys = o(o(rw["inputs"])["k"])
        let rwKid = s(o(rw["inputs"])["kid"])
        func rwK(_ kid: String) -> Data { unhex(s(o(rwKeys[kid])["secret"])) }
        let rwKey = rwK(rwKid)
        func rowScope(_ v: Any?) -> RowScopeData {
            let f = o(v)
            return RowScopeData(scope: s(f["scope"]), host: s(f["host"]), group: s(f["group"]), repo: s(f["repo"]))
        }
        func sealedText(_ v: Any?) -> String { s(o(v)["text"]) }
        // A freshly sealed text, opened as the record and field of a listed one.
        func boundAs(_ text: String, _ v: Any?) throws {
            let listed = o(v)
            let plain = try fieldOpen(kid: rwKid, accountKey: rwKey, record: s(listed["record"]), field: s(listed["field"]), text: text)
            try eq(hex(plain), s(listed["plain_hex"]))
        }
        check("rows: the four scope fields, built, read and refused") {
            for c in a(rw["scopes"]).map(o) {
                let want = rowScope(c["scope"])
                let built: RowScopeData
                switch want.scope {
                case "global": built = rowScopeGlobal()
                case "host": built = try rowScopeHost(atemId: want.host)
                case "group": built = try rowScopeGroup(groupId: want.group)
                default: built = try rowScopeRepo(kid: rwKid, accountKey: rwKey, repoKey: s(c["repo_key"]))
                }
                try eq(built, want, s(c["name"]))
                try rowScopeCheck(scope: want)
            }
            for c in a(rw["scopes_refused"]).map(o) {
                let scope = rowScope(c["scope"])
                try eq(try fieldCode { try rowScopeCheck(scope: scope) }, "bad_row", s(c["name"]))
                let sealed = try fieldCode { _ = try factSeal(kid: rwKid, accountKey: rwKey, id: "mem-1", scope: scope, content: "text") }
                try eq(sealed, "bad_row", s(c["name"]))
            }
            for key in a(rw["repo_keys_refused"]).map({ s($0) }) {
                try eq(try fieldCode { _ = try rowScopeRepo(kid: rwKid, accountKey: rwKey, repoKey: key) }, "bad_row", key)
            }
            try eq(try fieldCode { _ = try rowScopeRepo(kid: rwKid, accountKey: Data(count: 31), repoKey: "github.com/a/b") }, "bad_key")
        }
        check("rows: a fact, sealed, hashed and opened") {
            let c = o(rw["fact"])
            let (id, content) = (s(c["id"]), s(c["content"]))
            let scope = rowScope(c["scope"])
            try eq(try factOpen(kid: rwKid, accountKey: rwKey, id: id, content: sealedText(c["sealed"])), content)
            let sealed = try factSeal(kid: rwKid, accountKey: rwKey, id: id, scope: scope, content: content)
            try eq(sealed.scope, scope)
            try eq(sealed.contentHash, s(c["content_hash"]))
            try boundAs(sealed.content, c["sealed"])
            try eq(try fieldCode { _ = try factSeal(kid: rwKid, accountKey: rwKey, id: id, scope: scope, content: "") }, "bad_row")
        }
        check("rows: a skill version, sealed, hashed and opened") {
            let c = o(rw["skill"])
            let (scope, name, version) = (rowScope(c["scope"]), s(c["skill"]), u(c["version"]))
            let files = a(c["files"]).map(o)
            let plain = files.map { SkillFileData(path: s($0["path"]), bytes: unhex(s($0["bytes_hex"]))) }
            func seal(_ files: [SkillFileData]) throws -> SealedSkillData {
                try skillSeal(kid: rwKid, accountKey: rwKey, scope: scope, name: name, version: version, files: files)
            }
            let sealed = try seal(plain)
            try eq(sealed.contentHash, s(c["content_hash"]))
            var listed: [String: String] = [:]
            for f in files { listed[sealedText(f["sealed_path"])] = sealedText(f["sealed_file"]) }
            for row in [listed, sealed.files] {
                try eq(row.values.filter { $0.isEmpty }.count, 1, "the empty file")
                let opened = try skillOpen(kid: rwKid, accountKey: rwKey, scope: scope, name: name, version: version, files: row)
                try eq(opened, plain)
            }
            for r in a(rw["skills_refused"]).map(o) {
                let kid = s(r["kid"])
                let (other, row) = (rowScope(r["scope"]), r["files"] as! [String: String])
                let got = try fieldCode {
                    _ = try skillOpen(kid: kid, accountKey: rwK(kid), scope: other, name: s(r["skill"]), version: u(r["version"]), files: row)
                }
                try eq(got, s(r["code"]), s(r["name"]))
            }
            for r in a(rw["skill_seals_refused"]).map(o) {
                let files = a(r["paths"]).map { SkillFileData(path: s($0), bytes: utf8("text")) }
                try eq(try fieldCode { _ = try seal(files) }, "bad_row", s(r["name"]))
            }
        }
        check("rows: a vault") {
            let c = o(rw["vault"])
            let id = s(c["id"])
            let listed = o(c["summary"])
            let summary = s(listed["plain"])
            try eq(try vaultSummaryOpen(kid: rwKid, accountKey: rwKey, id: id, text: sealedText(listed["sealed"])), summary)
            try boundAs(try vaultSummarySeal(kid: rwKid, accountKey: rwKey, id: id, summary: summary), listed["sealed"])
            for entry in a(c["entries"]).map(o) {
                let plain = s(entry["plain"])
                try eq(try vaultEntryOpen(kid: rwKid, accountKey: rwKey, id: id, text: sealedText(entry["sealed"])), plain)
                try boundAs(try vaultEntrySeal(kid: rwKid, accountKey: rwKey, id: id, content: plain), entry["sealed"])
            }
            for c in a(rw["texts_refused"]).map(o) {
                let (kid, record, text) = (s(c["kid"]), s(c["id"]), s(c["text"]))
                let code = try fieldCode {
                    switch s(c["row"]) {
                    case "fact": _ = try factOpen(kid: kid, accountKey: rwK(kid), id: record, content: text)
                    case "summary": _ = try vaultSummaryOpen(kid: kid, accountKey: rwK(kid), id: record, text: text)
                    default: _ = try vaultEntryOpen(kid: kid, accountKey: rwK(kid), id: record, text: text)
                    }
                }
                try eq(code, s(c["code"]), s(c["name"]))
            }
        }
        check("rows: a stored row, sealed again under a new account key") {
            let cases = o(rw["reseal"])
            let held = a(cases["kids"]).map { AccountKey(kid: s($0), k: rwK(s($0))) }
            let repoKeys = a(cases["repo_keys"]).map { s($0) }
            func reseal(_ kind: String, _ row: [String: Any], _ keys: [AccountKey]) throws -> ResealedRowData {
                let scope = rowScope(row["scope"])
                switch kind {
                case "facts":
                    let fact = StoredFactData(id: s(row["id"]), scope: scope, content: s(row["content"]), contentHash: s(row["content_hash"]))
                    return try factReseal(keys: keys, kid: rwKid, repoKeys: repoKeys, row: fact)
                case "skills":
                    let files = row["files"] as! [String: String]
                    let skill = StoredSkillData(scope: scope, name: s(row["skill"]), version: u(row["version"]), files: files, contentHash: s(row["content_hash"]))
                    return try skillReseal(keys: keys, kid: rwKid, repoKeys: repoKeys, row: skill)
                default:
                    let entries = a(row["entries"]).map(o).map {
                        StoredVaultEntryData(entryNo: UInt32(u($0["entry_no"])), version: UInt32(u($0["version"])), content: s($0["content"]))
                    }
                    let vault = StoredVaultData(id: s(row["id"]), scope: scope, summary: s(row["summary"]), entries: entries)
                    return try vaultReseal(keys: keys, kid: rwKid, repoKeys: repoKeys, row: vault)
                }
            }
            // A body with its sealed texts opened in place of them.
            func opened(_ kind: String, _ row: [String: Any], _ body: [String: Any]) throws -> String {
                var plain = body
                switch kind {
                case "facts":
                    plain["content"] = try factOpen(kid: rwKid, accountKey: rwKey, id: s(row["id"]), content: s(body["content"]))
                case "skills":
                    let files = body["files"] as! [String: String]
                    let version = u(body["version"])
                    let list = try skillOpen(kid: rwKid, accountKey: rwKey, scope: rowScope(body), name: s(body["name"]), version: version, files: files)
                    plain["files"] = list.map { [$0.path, hex($0.bytes)] }
                default:
                    let id = s(row["id"])
                    plain["summary"] = try vaultSummaryOpen(kid: rwKid, accountKey: rwKey, id: id, text: s(body["summary"]))
                    plain["entries"] = try a(body["entries"]).map(o).map { entry -> [String: Any] in
                        var entry = entry
                        entry["content"] = try vaultEntryOpen(kid: rwKid, accountKey: rwKey, id: id, text: s(entry["content"]))
                        return entry
                    }
                }
                return canon(plain)
            }
            for kind in ["facts", "skills", "vaults"] {
                let list = a(cases[kind]).map(o)
                for c in list {
                    let (row, name, gives) = (o(c["row"]), s(c["name"]), s(c["gives"]))
                    if gives == "refused" {
                        try eq(try fieldCode { _ = try reseal(kind, row, held) }, s(c["code"]), name)
                        continue
                    }
                    switch try reseal(kind, row, held) {
                    case .unchanged: try eq("unchanged", gives, name)
                    case .unnamedRepo: try eq("unnamed_repo", gives, name)
                    case .rewrite(let body):
                        try eq("rewrite", gives, name)
                        let got = o(try JSONSerialization.jsonObject(with: utf8(body)))
                        try eq(try opened(kind, row, got), try opened(kind, row, o(c["body"])), name)
                    }
                }
                for (keys, code) in [
                    (held + [AccountKey(kid: "0123abcd", k: Data(count: 31))], "bad_key"),
                    (held + [AccountKey(kid: held[0].kid, k: Data(count: 32))], "key_conflict"),
                    (held.filter { $0.kid != rwKid }, "unavailable_kid"),
                ] {
                    try eq(try fieldCode { _ = try reseal(kind, o(list[0]["row"]), keys) }, code, kind)
                }
            }
        }

        print("swift conformance: \(passed) passed, \(failures.count) failed")
        for f in failures { print("FAIL \(f)") }
        XCTAssertEqual(failures, [], "conformance failures")
        XCTAssertEqual(passed, 258)
    }
}

// The custodian's clock `signUnlockGrant` reads once the provider returned
// (a custodian's is the larger of its wall clock and its durable high-water
// mark; the vectors' is fixed).
final class FixedCustodianClock: CustodianClock, @unchecked Sendable {
    private let now: UInt64
    init(_ now: UInt64) { self.now = now }
    func nowMs() -> UInt64 { now }
}
