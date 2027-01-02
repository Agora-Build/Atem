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
// row vectors (fixtures/rows/rows-v1.json) run through the Kotlin binding
// (UniFFI + JNA), the same checks as the WASM
// (bindings/js/conformance.mjs) and Swift runs. Usage:
//   java -Djna.library.path=<dir of libatem_client_ffi.so> -cp … \
//     atem.bindings.test.ConformanceKt <fixtures dir>
package atem.bindings.test

import java.io.File
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64
import uniffi.atem_client_ffi.*

private var passed = 0
private val failures = ArrayList<String>()

private fun check(name: String, f: () -> Unit) {
    try {
        f()
        passed++
    } catch (e: Throwable) {
        failures.add("$name: $e ${e.stackTrace.take(2).joinToString(" | ")}")
    }
}

private fun eq(a: Any?, b: Any?, what: String = "") {
    if (a != b) throw AssertionError("$what expected <$b> got <$a>")
}

fun AtemException.codeOf(): String = when (this) {
    is AtemException.Invalid -> code
    is AtemException.Membership -> code
    is AtemException.Channel -> code
    is AtemException.Refused -> code
    is AtemException.Restore -> code
    is AtemException.Publish -> code
    is AtemException.Push -> code
    is AtemException.Stored -> code
    is AtemException.Report -> code
    is AtemException.Credential -> code
    is AtemException.Custody -> code
    is AtemException.Keys -> code
    is AtemException.Field -> code
    is AtemException.Repos -> code
    is AtemException.BadWelcome -> "bad_welcome"
    is AtemException.Request -> "request"
    is AtemException.State -> "state"
}

fun AtemException.detailOf(): String? = when (this) {
    is AtemException.Invalid -> detail
    is AtemException.Membership -> detail
    is AtemException.Channel -> detail
    is AtemException.Refused -> detail
    is AtemException.Restore -> detail
    is AtemException.Publish -> detail
    is AtemException.Push -> detail
    is AtemException.Stored -> detail
    is AtemException.Report -> detail
    is AtemException.Credential -> detail
    is AtemException.Custody -> detail
    is AtemException.Keys -> detail
    is AtemException.Field -> detail
    is AtemException.Repos -> detail
    is AtemException.BadWelcome -> check
    is AtemException.Request -> detail
    is AtemException.State -> detail
}

private fun throwsCode(code: String, f: () -> Unit) {
    try {
        f()
    } catch (e: AtemException) {
        if (e.codeOf() == code || e.detailOf() == code) return
        throw AssertionError("expected $code, got ${e.codeOf()}/${e.detailOf()}")
    }
    throw AssertionError("expected $code, nothing thrown")
}

private fun b64u(s: String): ByteArray = Base64.getUrlDecoder().decode(s)

private fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)

private const val CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// A tag's 60 bits as written (XXXX-XXXX-XXXX, Crockford base32).
private fun tagBitsOf(tag: String): ULong =
    tag.filter { it != '-' }.fold(0uL) { bits, c ->
        val i = CROCKFORD.indexOf(c)
        require(i >= 0) { "not a tag character: $c" }
        (bits shl 5) or i.toULong()
    }

private fun sha256Hex(text: String): String = hex(MessageDigest.getInstance("SHA-256").digest(utf8(text)))

fun main(args: Array<String>) {
    val dir = File(args[0])
    fun load(name: String) = Json.parse(File(dir, "$name.json").readText())
    val enc = load("r9-vectors-encoding")
    val keys = load("r9-vectors-keys")["keys"]
    val mlog = load("r9-vectors-membership-log")
    val rec = load("r9-vectors-recovery")
    val hs = load("r9-vectors-channel-handshake")
    val grant = load("r9-vectors-browser-grant")
    val push = load("r9-vectors-push-hint")

    val account = mlog["account_id"].s()
    val genesis = mlog["genesis_hash"].s()
    val vectors = mlog["log"].arr() + mlog["others"].arr()
    val byLabel = vectors.associateBy { it["label"].s() }
    // Entries a vector file carries itself (the control vectors' SO7),
    // resolved by label in its chains as L's are.
    val carried = mutableMapOf<String, Any?>()
    fun entry(label: String) = Json.write((byLabel[label] ?: carried.getValue(label))["entry"])
    val l = mlog["log"].arr().map { Json.write(it["entry"]) }
    val now = HostClock(1793264001000uL, 1000uL, "boot-1")
    fun logL() = MembershipLog.verify(account, genesis, l, now)
    val mlogHead = LogHead(mlog["head"]["seq"].l().toULong(), mlog["head"]["hash"].s())

    // ------------------------------------------------------------ encoding
    check("enc fields") {
        val fields = enc["enc"][0]["fields_utf8"].arr().map { utf8(it.s()) }
        eq(hex(encodeFields(fields)), enc["enc"][0]["hex"])
    }
    check("enc u64") { eq(hex(encodeFields(listOf(unhex("0000000000000006")))), enc["enc"][1]["hex"]) }
    check("jcs") { eq(canonicalJson(enc["jcs"][0]["input"].s()), enc["jcs"][0]["jcs"]) }
    check("jcs refuses duplicates and floats") {
        throwsCode("not_strict_json") { canonicalJson("{\"a\":1,\"a\":2}") }
        throwsCode("not_strict_json") { canonicalJson("{\"a\":1.5}") }
    }
    check("p256 low S only") {
        val p = enc["p256_low_s"]
        val pub = PublicKeyData(KeyAlg.P256, unhex(keys[p["key"].s()]["auth"]["pub_hex"].s()))
        verifyRawSignature(pub, unhex(p["message_hex"].s()), unhex(p["sig_low_s_hex"].s()))
        throwsCode("high_s") { verifyRawSignature(pub, unhex(p["message_hex"].s()), unhex(p["sig_high_s_hex"].s())) }
    }
    check("ed25519 strict") {
        val e = enc["ed25519_strict"]
        val pub = PublicKeyData(KeyAlg.ED25519, unhex(keys[e["key"].s()]["host_key"]["pub_hex"].s()))
        verifyRawSignature(pub, unhex(e["message_hex"].s()), unhex(e["sig_hex"].s()))
        val bad = unhex(e["sig_hex"].s())
        bad[63] = (bad[63].toInt() xor 1).toByte()
        throwsCode("bad_signature") { verifyRawSignature(pub, unhex(e["message_hex"].s()), bad) }
    }

    // ---------------------------------------------------------------- keys
    check("test keys: label derivation and public halves") {
        for (device in listOf("dev-mac", "dev-phone", "dev-ipad", "dev-newmac")) {
            for (part in listOf("auth", "enc")) {
                val k = keys[device][part]
                eq(hashFields(listOf(utf8("atem-r9-test-key"), utf8("$device $part"))), k["secret_hex"], "$device $part label")
                val store = SoftwareKeyStore()
                if (part == "auth") store.insertP256("k", unhex(k["secret_hex"].s())) else store.insertX25519("k", unhex(k["secret_hex"].s()))
                eq(hex(store.publicKeyOf("k").raw), k["pub_hex"], "$device $part public")
                checkPublicKey(PublicKeyData(if (part == "auth") KeyAlg.P256 else KeyAlg.X25519, unhex(k["pub_hex"].s())))
            }
        }
        val store = SoftwareKeyStore()
        store.insertEd25519("h", unhex(keys["host-a"]["host_key"]["secret_hex"].s()))
        eq(hex(store.publicKeyOf("h").raw), keys["host-a"]["host_key"]["pub_hex"])
        store.insertEd25519("s", unhex(keys["svc-discord"]["auth"]["secret_hex"].s()))
        eq(hex(store.publicKeyOf("s").raw), keys["svc-discord"]["auth"]["pub_hex"])
    }
    check("enc_kid") {
        eq(encKid(PublicKeyData(KeyAlg.X25519, unhex(keys["dev-phone"]["enc"]["pub_hex"].s()))), push["open_details"][0]["enc_kid"])
    }

    // ---------------------------------------------------------- membership
    check("log L verifies to its head") { eq(logL().head(), mlogHead) }
    check("every entry: jcs, signing input, entry_hash") {
        for (v in vectors) {
            val label = v["label"].s()
            if (label == "K7_current_no_kit_sig") continue
            // A set out of order, a body over the size cap: the signed-object
            // parse itself refuses it.
            val reason = v.obj()["reason"]
            if (reason == "array_not_canonical" || reason == "too_large") {
                throwsCode(reason as String) { signedObjectInfo(Json.write(v["entry"])) }
                continue
            }
            // An entry of an action this verifier doesn't know is read by the
            // log alone (designs/groups.md §8).
            if (v.obj().containsKey("hold")) continue
            val info = signedObjectInfo(Json.write(v["entry"]))
            v.obj()["jcs"]?.let { eq(info.bodyJcs, it, "$label jcs") }
            v.obj()["signing_input_hex"]?.let { eq(hex(info.signingInput), it, "$label input") }
            eq(info.entryHash, v["entry_hash"], "$label hash")
        }
    }
    check("kit current without kit_sig is refused") {
        throwsCode("kit_sig_missing") { signedObjectInfo(entry("K7_current_no_kit_sig")) }
    }
    check("members and hosts of L") {
        val log = logL()
        val phone = log.member("dev-phone")!!
        eq(phone.kind, "native")
        eq(phone.status, MemberStatusKind.ACTIVE)
        eq(hex(phone.authKey.raw), keys["dev-phone"]["auth"]["pub_hex"])
        eq(hex(phone.encKey!!.raw), keys["dev-phone"]["enc"]["pub_hex"])
        eq(log.member("dev-ipad")!!.status, MemberStatusKind.REMOVED)
        eq(log.member("svc-discord")!!.kind, "service")
        eq(hex(log.host("host-a")!!.hostKey.raw), keys["host-a"]["host_key"]["pub_hex"])
        eq(log.host("host-a")!!.hostTrustGen, 1uL)
    }
    check("E7 extends L; its hedged retry is the same entry") {
        val log = logL()
        val r = log.extend(listOf(entry("E7")), now)
        eq(r.appended, 1uL)
        eq(r.stop, null)
        eq(r.head.hash, byLabel.getValue("E7")["entry_hash"])
        eq(signedObjectInfo(entry("E7_retry")).entryHash, byLabel.getValue("E7")["entry_hash"])
    }
    check("refusals in context") {
        fun stop(labels: List<String>) = logL().evaluate(labels.map(::entry), now).stop
        eq(stop(listOf("E7", "X8_badsig")), CarriageStop.Invalid(1uL, "bad_signature"))
        eq((stop(listOf("C6_mac")) as CarriageStop.Conflict).outcome, "freeze")
        eq((stop(listOf("C6_ipad")) as CarriageStop.Conflict).outcome, "ignored:signer_removed")
        eq(stop(listOf("X7_ipad")) is CarriageStop.Invalid, true)
        eq(stop(listOf("KB7", "KB8_stale")), CarriageStop.Invalid(1uL, "blob_version_not_increasing"))
        eq(stop(listOf("R7_wrong_key")), CarriageStop.Invalid(0uL, "bad_signature"))
    }
    check("a recovery_add waits 24 h on the verifier's clock") {
        val log = logL()
        eq(log.extend(listOf(entry("R7")), now).appended, 1uL)
        val pending = log.pendingRecovery(now)
        eq(pending.size, 1)
        eq(pending[0].entryHash, byLabel.getValue("R7")["entry_hash"])
        eq(pending[0].subject, "dev-newmac")
        eq(pending[0].effectiveAt, now.wallMs + 86400000uL)
        eq(log.member("dev-newmac")!!.status, MemberStatusKind.PENDING)
    }
    // A host's refusal of a hello and the next step (r9-vectors-held-tail's
    // hello_refusals; #234 item 2): a busy naming a recovery is a host paired
    // during the account's recovery and waiting for it,
    // HostWaitsForRecovery(entryHash, effectiveAt on the host's clock), apart
    // from this device's own WaitForRecovery; a busy carrying unknown_action
    // is a host held at an entry of an action its verifier doesn't know
    // (designs/groups.md §8), HostNeedsUpdate(seq, action); a record the
    // connection wouldn't read throws malformed.
    check("hello refusals: the next step, a waiting host's recovery and a host that needs an update among them") {
        val refusals = load("r9-vectors-held-tail")["hello_refusals"].arr()
        eq(refusals.size, 20)
        var waits = 0
        var updates = 0
        for (c in refusals) {
            val error = Json.write(c["error"])
            val next = c["next"]
            if (next == null) {
                throwsCode("malformed") { refusedNextStep(error) }
                continue
            }
            val want: NextStep = when (next["type"].s()) {
                "host_waits_for_recovery" -> {
                    waits++
                    NextStep.HostWaitsForRecovery(next["entry_hash"].s(), next["effective_at"].l().toULong())
                }
                "wait_for_recovery" -> NextStep.WaitForRecovery(next["entry_hash"].s(), next["effective_at"].l().toULong())
                "host_needs_update" -> {
                    updates++
                    NextStep.HostNeedsUpdate(next["seq"].l().toULong(), next["action"].s())
                }
                "reconnect" -> NextStep.Reconnect((next["need_before"] as Long?)?.toULong())
                "retry_later" -> NextStep.RetryLater
                "stop" -> NextStep.Stop
                else -> throw AssertionError("next ${next["type"]}")
            }
            eq(refusedNextStep(error), want, c["case"].s())
        }
        eq(waits to updates, 2 to 3)
    }
    check("the log's durable snapshot restores against the app's anchors") {
        val log = logL()
        log.extend(listOf(entry("R7")), now)
        val saved = log.storedJson()
        val later = HostClock(now.wallMs + 3600000uL, now.monoMs + 3600000uL, "boot-1")
        val restored = MembershipLog.fromStored(account, genesis, saved, later)
        eq(restored.head(), log.head())
        eq(restored.pendingRecovery(later)[0].effectiveAt, now.wallMs + 86400000uL, "same boot: from first sight")
        val reboot = HostClock(now.wallMs + 7200000uL, 500uL, "boot-2")
        eq(MembershipLog.fromStored(account, genesis, saved, reboot).pendingRecovery(reboot)[0].effectiveAt, reboot.wallMs + 86400000uL, "another boot: nothing waited was persisted")
        throwsCode("account_mismatch") { MembershipLog.fromStored("acct-other", genesis, saved, now) }
        throwsCode("genesis_mismatch") { MembershipLog.fromStored(account, byLabel.getValue("SUB1")["entry_hash"].s(), saved, now) }
        throwsCode("malformed") { MembershipLog.fromStored(account, genesis, saved.substring(0, saved.length / 2), now) }
        throwsCode("stored_invalid") { MembershipLog.fromStored(account, genesis, saved.replaceFirst("{", "{\"extra\":1,"), now) }
    }
    check("a wait-ended decision survives the snapshot") {
        val log = logL()
        log.extend(listOf(entry("R7")), now)
        val day = HostClock(now.wallMs + 86400000uL, now.monoMs + 86400000uL, "boot-1")
        eq(log.advance(day).isNotEmpty(), true)
        val saved = log.storedJson()
        eq(saved.contains("\"reason\":\"wait_ended\""), true)
        val restored = MembershipLog.fromStored(account, genesis, saved, day)
        eq(restored.member("dev-newmac")!!.status, MemberStatusKind.ACTIVE)
        eq(restored.extend(listOf(entry("N8")), day).appended, 1uL, "N8 relies on the decision")
        throwsCode("unsupported_version") { MembershipLog.fromStored(account, genesis, saved.replace("\"v\":1", "\"v\":2"), day) }
    }
    check("draft + publish reproduces E7 (Kotlin signer through the foreign trait)") {
        val log = logL()
        val e7 = byLabel.getValue("E7")["entry"]["body"]
        val body = log.draftEntry("dev-phone", e7["signed_at"].l().toULong(),
            Json.write(mapOf("action" to "remove", "device_id" to e7["device_id"])))
        eq(body, byLabel.getValue("E7")["jcs"])
        val phone = JdkKeys()
        phone.addP256("dev-phone/auth", unhex(keys["dev-phone"]["auth"]["secret_hex"].s()), unhex(keys["dev-phone"]["auth"]["pub_hex"].s()))
        val p = EntryPublisher()
        p.prepare(log, body)
        check(p.preparedJson() != null)
        val req = p.sign(phone, "dev-phone/auth", null)
        // The JDK's ECDSA nonce is random: same entry_hash, another signature.
        eq(req.entryHash, byLabel.getValue("E7")["entry_hash"])
        eq(req.expected, mlogHead)
        eq(phone.requests.single().purpose, SigningPurpose.REMOVE)
        eq(phone.requests.single().freshConfirmation, true)
        eq(phone.requests.single().bodyJson, body)
        verifySignedObject(req.entryJson, PublicKeyData(KeyAlg.P256, unhex(keys["dev-phone"]["auth"]["pub_hex"].s())))
        // A restart: the saved state resumes (one append per device, so the
        // old object goes first).
        val saved = p.preparedJson()!!
        p.destroy()
        val resumed = EntryPublisher.resume(saved)
        eq(resumed.outstanding()!!.entryHash, req.entryHash)
        eq(resumed.replyStored(log, now), PublishOutcome.Committed(LogHead(7uL, byLabel.getValue("E7")["entry_hash"].s())))
        eq(log.head().seq, 7uL)
        eq(resumed.preparedJson(), null)
        // The software store (bots) reproduces E7's RFC 6979 signature exactly.
        val store = SoftwareKeyStore()
        store.insertP256("dev-phone/auth", unhex(keys["dev-phone"]["auth"]["secret_hex"].s()))
        val p2 = EntryPublisher()
        p2.prepare(logL(), body)
        eq(canonicalJson(p2.sign(store.provider(), "dev-phone/auth", null).entryJson), canonicalJson(entry("E7")))
        p2.destroy()
    }
    check("a draft the verifier would refuse is refused before signing") {
        throwsCode("membership_invalid") { logL().draftEntry("dev-phone", 1uL, "{\"action\":\"remove\"}") }
    }

    check("capacity and the service change guard (D23)") {
        val log = logL()
        eq(log.capacity(), CapacityInfo(6uL, 1024uL, 3uL, 256uL, 1uL, 64uL, CapacityLevelKind.OK, CapacityLevelKind.OK, CapacityLevelKind.OK, CapacityLevelKind.OK))
        val e5 = byLabel.getValue("E5")["entry"]["body"]
        val svc = e5["member"]
        val at = e5["signed_at"].l().toULong()
        val day = 86_400_000L
        fun change(ops: Any?, expiresAt: Long) = Json.write(mapOf(
            "action" to "set_roles", "device_id" to "svc-discord", "roles" to listOf("service"),
            "scope" to svc["scope"].obj() + ("ops" to ops), "expires_at" to expiresAt))
        val renew = change(svc["scope"]["ops"], svc["expires_at"].l() + day)
        eq(log.checkChange(renew, at + 3_600_000uL), ChangeRefusalInfo.ServiceChangeTooSoon(at, at + day.toULong()), "a renewal within 24 h")
        eq(log.checkChange(renew, at + day.toULong()), null, "after 24 h")
        eq(log.checkChange(change(listOf("view"), svc["expires_at"].l()), at + 3_600_000uL), null, "narrowing")
        eq(log.checkChange("{\"action\":\"remove\",\"device_id\":\"svc-discord\"}", at + 3_600_000uL), null, "removal")
        val hostKey = byLabel.getValue("E2")["entry"]["body"]["host"]["host_key"]
        val addHost = Json.write(mapOf("action" to "add_host", "host" to mapOf("host_id" to "host-b", "host_trust_gen" to 1L, "host_key" to hostKey)))
        eq(log.checkChange(addHost, at), null, "a host with room")
        throwsCode("membership_invalid") { log.checkChange("{\"action\":\"remove\"}", at) }
    }

    check("check_change keeps a k_backup's listed kids; check_k_backup_prune prunes only the tail (#234)") {
        val log = logL()
        eq(log.extend(listOf(entry("KB7"), entry("KB8")), now).appended, 2uL)
        val kb8 = byLabel.getValue("KB8")["entry"]["body"]["k_backup"]
        eq(kb8["kids"].arr().map { it.s() }, listOf("7a3c9e10", "b982533d", "1f2e3d4c"))
        fun backup(kids: List<String>) = Json.write(mapOf(
            "action" to "k_backup", "k_backup" to kb8.obj() + mapOf("blob_version" to 5L, "kids" to kids)))
        val at = byLabel.getValue("KB8")["entry"]["body"]["signed_at"].l().toULong() + 1uL
        val kids = listOf("7a3c9e10", "b982533d", "1f2e3d4c")
        eq(log.checkChange(backup(kids), at), null, "the same kids again")
        eq(log.checkChange(backup(listOf("c0ffee00") + kids), at), null, "a new current kid")
        eq(log.checkChange(backup(listOf("b982533d", "1f2e3d4c")), at), ChangeRefusalInfo.KBackupDropsKid("7a3c9e10"), "the rollback")
        eq(log.checkChange(backup(listOf("7a3c9e10", "b982533d")), at), ChangeRefusalInfo.KBackupDropsKid("1f2e3d4c"), "a prune not declared")
        eq(log.checkChange(backup(listOf("b982533d", "7a3c9e10", "1f2e3d4c")), at), ChangeRefusalInfo.KBackupOlderKidFirst("b982533d"), "an older kid first")
        eq(log.checkChange(backup(listOf("7a3c9e10", "1f2e3d4c", "b982533d")), at), ChangeRefusalInfo.KBackupOutOfOrder("1f2e3d4c"), "kept kids reordered")
        eq(log.checkChange(backup(kids + "c0ffee00"), at), ChangeRefusalInfo.KBackupOutOfOrder("c0ffee00"), "a new kid not first")
        eq(log.checkKBackupPrune(backup(listOf("7a3c9e10", "b982533d")), at, listOf("1f2e3d4c")), null, "the oldest pruned")
        eq(log.checkKBackupPrune(backup(listOf("7a3c9e10")), at, listOf("b982533d", "1f2e3d4c")), null, "every older kid pruned")
        eq(log.checkKBackupPrune(backup(listOf("7a3c9e10", "1f2e3d4c")), at, listOf("b982533d")), ChangeRefusalInfo.KBackupPruneNotTrailing("b982533d"), "not trailing")
        eq(log.checkKBackupPrune(backup(listOf("b982533d", "1f2e3d4c")), at, listOf("7a3c9e10")), ChangeRefusalInfo.KBackupPruneNotTrailing("7a3c9e10"), "never the current kid")
        val remove = "{\"action\":\"remove\",\"device_id\":\"svc-discord\"}"
        eq(log.checkKBackupPrune(remove, at, listOf()), null, "another action")
        eq(log.checkKBackupPrune(remove, at, listOf("1f2e3d4c")), ChangeRefusalInfo.KBackupPruneNotTrailing("1f2e3d4c"), "another action prunes nothing")
        eq(logL().checkChange(backup(listOf("b982533d")), at), null, "the account's first backup")
    }

    check("service builders: add, set_roles, renewal, narrowing (§R9.6)") {
        val log = logL()
        val e5 = byLabel.getValue("E5")["entry"]["body"]
        val svc = e5["member"]
        val at = e5["signed_at"].l().toULong()
        val exp = svc["expires_at"].l().toULong()
        val day = 86_400_000uL
        val svcKey = PublicKeyData(KeyAlg.ED25519, unhex(keys["svc-discord"]["auth"]["pub_hex"].s()))
        fun strs(v: Any?) = v.arr().map { it.s() }
        val hosts = strs(svc["scope"]["hosts"])
        val ops = strs(svc["scope"]["ops"])
        // E5's member, rebuilt from its parts in another order: the vector's bytes.
        val shuffled = ServiceScopeInfo(hosts, null, null, ops.reversed().filter { it != "view" })
        eq(serviceAddAction("svc-discord", svcKey, shuffled, exp, at), canonicalJson(Json.write(mapOf("action" to "add", "member" to svc))))
        eq(log.serviceGrant("svc-discord"), ServiceGrantInfo(ServiceScopeInfo(hosts, null, null, ops), exp))
        eq(log.serviceGrant("dev-phone"), null)
        val newSvc = serviceAddAction("svc-new", svcKey, ServiceScopeInfo(listOf("host-a"), null, listOf("ses-bbbbbbbbbbbb", "ses-aaaaaaaaaaaa"), listOf("prompt")), at + 3_600_000uL, at)
        eq(Json.write(Json.parse(newSvc)["member"]["scope"]), "{\"hosts\":[\"host-a\"],\"ops\":[\"prompt\",\"view\"],\"sessions\":[\"ses-aaaaaaaaaaaa\",\"ses-bbbbbbbbbbbb\"]}")
        log.draftEntry("dev-phone", at, newSvc)
        eq(log.checkChange(newSvc, at), null, "an add with room")
        fun change(o: List<String>, e: ULong) = canonicalJson(Json.write(mapOf(
            "action" to "set_roles", "device_id" to "svc-discord", "roles" to listOf("service"),
            "scope" to svc["scope"].obj() + ("ops" to o), "expires_at" to e.toLong())))
        val renew = log.serviceRenewalAction("svc-discord", exp + day, at + day)
        eq(renew, change(ops, exp + day), "renewal")
        eq(log.checkChange(renew, at + 3_600_000uL), ChangeRefusalInfo.ServiceChangeTooSoon(at, at + day), "a renewal is paced")
        val viewOnly = ServiceScopeInfo(hosts, null, null, listOf("view"))
        val narrow = log.serviceNarrowingAction("svc-discord", viewOnly, null, at + 3_600_000uL)
        eq(narrow, change(listOf("view"), exp), "narrowing")
        eq(log.checkChange(narrow, at + 3_600_000uL), null, "a narrowing isn't paced")
        eq(serviceSetRolesAction("svc-discord", viewOnly, exp, at), narrow)
        throwsCode("not_a_narrowing") { log.serviceNarrowingAction("svc-discord", ServiceScopeInfo(hosts, null, null, listOf("stop", "view")), null, at) }
        throwsCode("not_a_narrowing") { log.serviceNarrowingAction("svc-discord", ServiceScopeInfo(hosts, null, null, ops), null, at) }
        throwsCode("not_a_renewal") { log.serviceRenewalAction("svc-discord", exp, at) }
        throwsCode("not_a_service") { log.serviceRenewalAction("dev-phone", exp + day, at) }
        throwsCode("bad_scope") { serviceSetRolesAction("svc-discord", ServiceScopeInfo(listOf(), null, null, listOf("view")), exp, at) }
        throwsCode("bad_scope") { serviceSetRolesAction("svc-discord", ServiceScopeInfo(listOf("host-a"), null, null, listOf("fly")), exp, at) }
        throwsCode("service_expiry") { serviceSetRolesAction("svc-discord", ServiceScopeInfo(listOf("host-a"), null, null, listOf()), at + 90uL * day + 1uL, at) }
        throwsCode("wrong_alg") { serviceAddAction("svc-x", PublicKeyData(KeyAlg.X25519, unhex(keys["dev-phone"]["enc"]["pub_hex"].s())), ServiceScopeInfo(listOf("host-a"), null, null, listOf()), at, at) }
    }
    // r9_svc vectors: atem-client's own file (crates/atem-client/vectors).
    val svcFp = Json.parse(File(dir, "../../../crates/atem-client/vectors/r9-svc-fingerprint.json").readText())
    check("service key fingerprint r9_svc (atem-client vectors)") {
        fun alg(name: String) = when (name) { "p256" -> KeyAlg.P256; "ed25519" -> KeyAlg.ED25519; else -> KeyAlg.X25519 }
        for (c in svcFp["valid"].arr()) {
            eq(hex(b64u(c["auth_key"]["pub"].s())), c["pub_hex"].s(), c["case"].s())
            eq(serviceKeyFingerprint(PublicKeyData(alg(c["auth_key"]["alg"].s()), b64u(c["auth_key"]["pub"].s()))), c["fingerprint"].s(), c["case"].s())
        }
        for (c in svcFp["invalid"].arr()) {
            throwsCode(c["code"].s()) { serviceKeyFingerprint(PublicKeyData(alg(c["auth_key"]["alg"].s()), b64u(c["auth_key"]["pub"].s()))) }
        }
        val discord = svcFp["valid"].arr().first { it["case"].s().contains("svc-discord") }
        eq(logL().serviceKeyFingerprint("svc-discord"), discord["fingerprint"].s())
        eq(logL().serviceKeyFingerprint("dev-phone"), null)
    }
    // The host's own vector (src/memory/account_keys.rs H1_VECTOR): h1. of
    // "github.com/agora/atem" under K = [7; 32], kid 0123abcd.
    val h1Vector = "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6"
    check("repo keys and their keyed hashes") {
        eq(repoKeyOfRemote("git@github.com:Agora-Build/Atem.git"), "github.com/agora-build/atem")
        eq(repoKeyOfRemote("https://user:tok@github.com/Agora-Build/Atem.git/"), "github.com/agora-build/atem")
        eq(repoKeyOfRemote("file:///srv/repo.git"), null)
        eq(localFolderKey("Scratch"), "local:Scratch")
        eq(hex(repoKeyHashInput("github.com/agora/atem")), hex(utf8("github.com/agora/atem")))
        eq(repoKeyHash(AccountKey("0123abcd", ByteArray(32) { 7 }), "github.com/agora/atem"), h1Vector)
        val hmac = javax.crypto.Mac.getInstance("HmacSHA256")
        hmac.init(javax.crypto.spec.SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256"))
        val mac = hmac.doFinal(repoKeyHashInput("github.com/agora/atem"))
        eq(repoKeyHashFromMac("0123abcd", mac), h1Vector)
        throwsCode("malformed") { repoKeyHashFromMac("01.23", mac) }
        throwsCode("malformed") { repoKeyHashFromMac("0123abcd", ByteArray(31)) }
        eq(isRepoKeyHash(h1Vector), true)
        eq(isRepoKeyHash("h1.0123abcd.zz"), false)
    }

    // --------------------- the device list: groups, a host's encryption key
    // The vectors of `others` that follow a `chain` on log L (P*, F*, H*,
    // SV*, U*, EK*; designs/groups.md): a valid one may carry `expect`, the
    // state a verifier derives after it (read here through the log's
    // queries: the live groups, the removed ones, the hosts that may
    // message each other, a host's machine proof and its encryption keys); a
    // held one `hold`, the entry of an action this verifier doesn't know that
    // the list is held at (`evaluate` and `extend` stop there,
    // `unknownAction` says where); a refused one `valid: false` and `reason`
    // (`evaluate` stops with it at index 0; a body the signed-object parse
    // refuses, `array_not_canonical` or `too_large`, never reaches the log:
    // `evaluate` throws). `group_set`, `group_remove` and `host_enc_key`
    // are also rebuilt by their builders, byte for byte, where a builder can
    // write the body, and a manager signs them through the foreign provider
    // under purposes that name them.
    val builtActions = setOf("group_set", "group_remove", "host_enc_key")
    // The groups the P* vectors use.
    val groupIds = listOf("3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3", "8b1d4c7e-2a6f-4e39-b05d-71c8e3f9a4d2", "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15")
    val chained = mlog["others"].arr().filter { it.obj().containsKey("chain") }
    fun strs(v: Any?) = v.arr().map { it.s() }
    fun logAfter(chain: List<String>): MembershipLog {
        val log = logL()
        // A carriage holds at most 64 entries.
        for (part in chain.chunked(32)) eq(log.extend(part.map(::entry), now).stop, null, "chain $chain")
        return log
    }
    fun hostKeyName(hostId: String, gen: Long) = if (gen == 1L) hostId else "$hostId-gen-$gen"
    fun encKeyOf(k: Any?) = PublicKeyData(KeyAlg.X25519, b64u(k["pub"].s()))
    // A body's key object with the alg it names (a vector may carry another).
    fun keyOf(k: Any?) = PublicKeyData(
        when (val alg = k["alg"].s()) {
            "x25519" -> KeyAlg.X25519
            "ed25519" -> KeyAlg.ED25519
            "p256" -> KeyAlg.P256
            else -> error(alg)
        },
        b64u(k["pub"].s()))
    fun pubOut(raw: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
    fun algName(alg: KeyAlg) = when (alg) {
        KeyAlg.P256 -> "p256"
        KeyAlg.ED25519 -> "ed25519"
        KeyAlg.X25519 -> "x25519"
    }
    fun idsOf(groups: List<GroupInfo>) = groups.map { it.id }
    // A group as the vectors' `expect` states it.
    fun groupOut(p: GroupInfo): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>("name" to p.name, "address" to p.address, "hosts" to p.hosts, "messaging" to p.messaging)
        p.reposHash?.let { out["repos_hash"] = it }
        return out
    }
    // What the vectors' `expect` writes down, read through the queries.
    fun stateOf(log: MembershipLog): Map<String, Any?> {
        val hosts = LinkedHashMap<String, Any?>()
        val machines = LinkedHashMap<String, Any?>()
        val encKeys = LinkedHashMap<String, Any?>()
        fun keyOut(k: HostEncKeyInfo) = linkedMapOf<String, Any?>(
            "enc_kid" to k.encKid,
            "pub" to pubOut(k.key.raw),
            "seq" to k.seq.toLong(),
            "host_trust_gen" to k.hostTrustGen.toLong())
        for (id in listOf("host-a", "host-b")) {
            val host = log.host(id)
            val epoch = log.hostMembershipEpoch(id)
            if (host != null) {
                hosts[id] = host.hostTrustGen.toLong()
                if (epoch == null) throw AssertionError("$id: a host without a membership epoch")
                host.machine?.let { m ->
                    val machine = linkedMapOf<String, Any?>("kind" to m.kind)
                    m.key?.let { machine["key"] = mapOf("alg" to algName(it.alg), "pub" to pubOut(it.raw)) }
                    m.value?.let { machine["value"] = it }
                    machines[id] = machine
                }
            } else {
                eq(epoch, null, "$id epoch without an add_host")
            }
            log.hostEncKey(id)?.let { keys ->
                val entry = linkedMapOf<String, Any?>("current" to keyOut(keys.current))
                keys.previous?.let { p ->
                    entry["previous"] = keyOut(p.key).also { it["retired"] = p.retired; it["replaced_at_seq"] = p.replacedAtSeq.toLong() }
                }
                encKeys[id] = entry
            }
        }
        val groups = LinkedHashMap<String, Any?>()
        for (p in log.groups()) groups[p.id] = groupOut(p)
        val granted = idsOf(log.messagingGroups("host-a", "host-b"))
        val messaging = if (granted.isEmpty()) emptyList<Any?>() else listOf(mapOf("hosts" to listOf("host-a", "host-b"), "groups" to granted))
        val state = linkedMapOf<String, Any?>(
            "hosts" to hosts,
            "groups" to groups,
            "removed_groups" to groupIds.filter { log.groupRemoved(it) },
            "messaging" to messaging,
            "host_enc_keys" to encKeys)
        if (machines.isNotEmpty()) state["machines"] = machines
        return state
    }
    check("device list: the queries read every vector's expect, refusals carry their reason, a held list says where it is held") {
        var valid = 0
        var stated = 0
        var refused = 0
        var thrown = 0
        var held = 0
        for (v in chained) {
            val label = v["label"].s()
            val chain = strs(v["chain"])
            val log = logAfter(chain)
            val before = log.head()
            val hold = v.obj()["hold"]
            if (hold != null) {
                held++
                val unknown = UnknownActionInfo(hold["seq"].l().toULong(), hold["action"].s())
                val stop = CarriageStop.UnknownAction(0uL, unknown.seq, unknown.action)
                // A look changes nothing; an extend remembers where it stopped.
                val looked = log.evaluate(listOf(entry(label)), now)
                eq(looked.stop, stop, label)
                eq(looked.appended, 0uL, label)
                eq(log.unknownAction(), null, label)
                val r = log.extend(listOf(entry(label)), now)
                eq(r.stop, stop, label)
                eq(r.appended, 0uL, label)
                eq(log.head(), before, "$label: nothing committed")
                eq(log.frozen(), null, "$label: nothing frozen")
                eq(log.unknownAction(), unknown, label)
                eq(log.snapshot().unknownAction(), unknown, label)
                // The whole chain read at once: the entries before it, and the hold.
                val read = MembershipLog.verify(account, genesis, l + chain.map(::entry) + entry(label), now)
                eq(read.head(), before, label)
                eq(read.unknownAction(), unknown, label)
                continue
            }
            if (v.obj()["valid"] == false) {
                refused++
                val reason = v["reason"].s()
                try {
                    val r = log.evaluate(listOf(entry(label)), now)
                    eq(r.stop, CarriageStop.Invalid(0uL, reason), label)
                    eq(r.appended, 0uL, label)
                } catch (e: AtemException) {
                    // The parse refuses it before the log sees it: `evaluate`
                    // throws that code, nothing is carried.
                    if (e.codeOf() != reason || reason !in setOf("array_not_canonical", "too_large")) {
                        throw AssertionError("$label: ${e.codeOf()}/${e.detailOf()}")
                    }
                    thrown++
                }
                eq(log.unknownAction(), null, "$label: no hold")
                continue
            }
            valid++
            val r = log.extend(listOf(entry(label)), now)
            eq(r.stop, null, label)
            eq(r.appended, 1uL, label)
            eq(r.head.hash, v["entry_hash"], label)
            eq(log.unknownAction(), null, label)
            val expect = v.obj()["expect"] ?: continue
            stated++
            eq(stateOf(log), expect.obj(), label)
            val granted = expect["messaging"].arr().firstOrNull()?.let { strs(it["groups"]) } ?: emptyList()
            for ((a, b) in listOf("host-a" to "host-b", "host-b" to "host-a")) {
                eq(idsOf(log.messagingGroups(a, b)), granted, "$label $a $b")
                eq(log.mayMessage(a, b), granted.isNotEmpty(), "$label $a $b")
            }
            // A host and itself are not two hosts.
            eq(log.mayMessage("host-a", "host-a"), false, label)
            eq(log.messagingGroups("host-a", "host-a"), emptyList<GroupInfo>(), label)
            for (id in listOf("host-a", "host-b")) {
                val ofHost = expect["groups"].obj().filter { strs(it.value["hosts"]).contains(id) }.keys.sorted()
                eq(idsOf(log.hostGroups(id)), ofHost, "$label $id")
            }
            for (p in log.groups()) {
                eq(log.group(p.id), p, label)
                eq(log.groupByAddress(p.address.uppercase()), p, "$label: an address is compared ignoring ASCII case")
                eq(log.groupRemoved(p.id), false, label)
            }
            for (id in strs(expect["removed_groups"])) eq(log.group(id), null, label)
        }
        eq(held, 3)
        // The sets out of order of the actions this verifier knows, and the
        // body over the size cap.
        eq(thrown, 5)
        check(valid >= 100 && stated >= 29 && refused >= 87) { "$valid valid ($stated with expect), $refused refused" }
    }
    check("device list: a carriage commits up to an unknown action and stops there; the hold ends when the head moves; one that doesn't hold is refused") {
        val log = logL()
        val r = log.extend(listOf("P7_add_host_b", "P8_set", "U9_hold").map(::entry), now)
        eq(r.appended, 2uL)
        eq(r.stop, CarriageStop.UnknownAction(2uL, 9uL, "group_archive"))
        eq(log.head().seq, 8uL)
        eq(log.unknownAction(), UnknownActionInfo(9uL, "group_archive"))
        // The entries before it count: the group is live.
        eq(log.groups().size, 1)
        // Nothing behind the held entry is read.
        val again = log.extend(listOf("U9_hold", "P9_second").map(::entry), now)
        eq(again.appended, 0uL)
        eq(log.head().seq, 8uL)
        // Another entry at that seq this verifier knows moves the head: the
        // hold it remembered names no next entry any more.
        val moved = log.extend(listOf(entry("P9_second")), now)
        eq(moved.appended, 1uL)
        eq(moved.stop, null)
        eq(log.unknownAction(), null)
        // An unknown action that doesn't hold (not one past the head) refuses
        // the chain it is read in, and a carriage whole.
        try {
            MembershipLog.verify(account, genesis, l + entry("U7_wrong_seq"), now)
            throw AssertionError("a chain with an unknown action that doesn't hold verified")
        } catch (e: AtemException.Membership) {
            eq(e.detail, "malformed")
            eq(e.index, 6uL)
        }
        val fresh = logL()
        val refused = fresh.extend(listOf("P7_add_host_b", "U7_wrong_seq").map(::entry), now)
        eq(refused.appended, 0uL)
        eq(refused.stop, CarriageStop.Invalid(1uL, "malformed"))
        eq(fresh.head().seq, 6uL)
        eq(fresh.unknownAction(), null)
    }
    // The group a `group_set` body carries, when every field has the
    // type the builder takes (null for a body no caller of the builder can
    // express: a field missing or of another type).
    fun groupOf(group: Any?): GroupInfo? {
        val o = group as? Map<*, *> ?: return null
        val hosts = (o["hosts"] as? List<*> ?: return null).map { it as? String ?: return null }
        val reposHash = if (o.containsKey("repos_hash")) (o["repos_hash"] as? String ?: return null) else null
        return GroupInfo(
            o["id"] as? String ?: return null,
            o["name"] as? String ?: return null,
            o["address"] as? String ?: return null,
            hosts,
            o["messaging"] as? Boolean ?: return null,
            reposHash)
    }
    fun buildAction(body: Any?): String {
        val at = body["signed_at"].l().toULong()
        return when (val action = body["action"].s()) {
            "group_set" -> groupSetAction(groupOf(body["group"])!!, at)
            "group_remove" -> groupRemoveAction(body["group_id"].s(), at)
            "host_enc_key" -> hostEncKeyAction(body["host_id"].s(), body["host_trust_gen"].l().toULong(), keyOf(body["enc_key"]), body["enc_sig"].s(), body["retire_previous"] == true, at)
            else -> error(action)
        }
    }
    // A body no builder writes: another signer's entry (a builder's action is
    // drafted for the signer that asks), or a shape outside the builders'
    // inputs (`retire_previous: false`, a field of another type or missing, a
    // field the action doesn't have, a set out of order).
    fun unbuildable(v: Any?): Boolean {
        val body = v["entry"]["body"]
        return body["signer"] != "dev-mac" ||
            body["retire_previous"] == false ||
            (body["action"] == "group_set" && groupOf(body["group"]) == null) ||
            (body["action"] == "group_remove" && body["group_id"] !is String) ||
            v.obj()["reason"] in setOf<Any?>("unknown_field", "array_not_canonical")
    }
    val unbuiltWant = listOf(
        "P9_bad_before_signer", "P11_signer_before_removed", "P8_id_missing", "P8_name_number", "P8_hosts_missing", "P8_messaging_missing",
        "P8_messaging_string", "P8_group_string", "P8_hosts_unsorted", "P8_hosts_duplicate", "P8_unknown_field", "P9_remove_with_group",
        "P9_set_by_service", "P9_set_by_recovery", "P9_set_by_phone", "EK8_retire_false")
    check("device list: the builders reproduce the vectors; check_change advises on a new group beside 64 live ones and a reused key; change_advisories on an early second rotation") {
        var built = 0
        var refusedByBuilder = 0
        var full = 0
        var advised = 0
        val unbuilt = ArrayList<String>()
        for (v in chained.filter { builtActions.contains(it["entry"]["body"]["action"].s()) }) {
            val label = v["label"].s()
            val body = v["entry"]["body"]
            if (unbuildable(v)) {
                unbuilt.add(label)
                continue
            }
            // A shape the verifier refuses by itself is the builder's refusal too.
            val reason = v.obj()["reason"]
            if (reason in setOf<Any?>("bad_group", "malformed", "wrong_alg")) {
                throwsCode(reason as String) { buildAction(body) }
                refusedByBuilder++
                continue
            }
            val log = logAfter(strs(v["chain"]))
            val action = buildAction(body)
            built++
            val signedAt = body["signed_at"].l().toULong()
            eq(log.draftEntry("dev-mac", signedAt, action), v["jcs"], label)
            // A group that isn't live, beside 64 live ones.
            val newAtTheLimit = body["action"] == "group_set" && log.groups().size == 64 && log.group(body["group"]["id"].s()) == null
            if (newAtTheLimit) full++
            val want = when {
                newAtTheLimit -> ChangeRefusalInfo.GroupsFull
                reason == "enc_key_reused" -> ChangeRefusalInfo.EncKeyReused
                else -> null
            }
            eq(log.checkChange(action, signedAt), want, "$label check_change")
            if (reason == "too_many_groups") eq(want, ChangeRefusalInfo.GroupsFull, label)
            // change_advisories: check_change's refusal, else
            // previous_key_window for a host_enc_key of a host whose previous
            // key isn't retired and was replaced by an entry signed less
            // than 24 h before.
            val hostId = body.obj()["host_id"] as? String
            val previous = if (body["action"].s() == "host_enc_key" && want == null && hostId != null) log.hostEncKey(hostId)?.previous?.takeIf { !it.retired } else null
            val replacedAt = previous?.let { p -> (mlog["log"].arr().map { it["label"].s() } + strs(v["chain"])).map { byLabel.getValue(it)["entry"]["body"] }.first { it["seq"].l().toULong() == p.replacedAtSeq }["signed_at"].l().toULong() }
            val window = if (previous != null && signedAt < replacedAt!! + 86_400_000uL) listOf(ChangeAdvisoryInfo.PreviousKeyWindow(hostId!!, previous.key.encKid, previous.replacedAtSeq, replacedAt)) else emptyList()
            eq(log.changeAdvisories(action, signedAt), ChangeReviewInfo(want, window), "$label change_advisories")
            advised += window.size
        }
        // A new group beside 64: the one the verifier refuses for it, and
        // the one it refuses for its address first; one that follows a
        // removal is let through.
        eq(full, 2)
        // Every vector of the three actions reproduces through its builder,
        // but those no builder writes and the shapes the builder itself
        // refuses.
        eq(unbuilt, unbuiltWant)
        check(built >= 100 && refusedByBuilder >= 20) { "$built built, $refusedByBuilder refused by the builder" }
        check(advised >= 1) { "$advised advised" }
    }
    check("device list: shapes the verifier refuses by itself") {
        fun good() = GroupInfo(groupIds[0], "Atem", "atem", listOf("host-b", "host-a", "host-b"), true, null)
        // A group's hosts are a set, in any order.
        eq(groupSetAction(good(), 1uL),
            "{\"action\":\"group_set\",\"group\":{\"address\":\"atem\",\"hosts\":[\"host-a\",\"host-b\"],\"id\":\"${groupIds[0]}\",\"messaging\":true,\"name\":\"Atem\"}}")
        val edits = listOf<(GroupInfo) -> GroupInfo>(
            { it.copy(id = it.id.uppercase()) },
            { it.copy(id = "atem") },
            { it.copy(name = "") },
            { it.copy(name = "a\nb") },
            { it.copy(address = "astation") },
            { it.copy(address = "AStation") },
            { it.copy(address = "a_b") },
            { it.copy(hosts = listOf("Not an id")) },
            { it.copy(reposHash = "AB".repeat(32)) },
            { it.copy(reposHash = "ab".repeat(31)) })
        for ((i, edit) in edits.withIndex()) {
            try {
                groupSetAction(edit(good()), 1uL)
                throw AssertionError("edit $i built")
            } catch (e: AtemException.Membership) {
                eq(e.code, "membership_invalid", "edit $i")
                eq(e.detail, "bad_group", "edit $i")
            }
        }
        throwsCode("bad_group") { groupRemoveAction("atem", 1uL) }
        throwsCode("bad_group") { groupRemoveAction(groupIds[0].uppercase(), 1uL) }
        eq(groupRemoveAction(groupIds[0], 1uL), "{\"action\":\"group_remove\",\"group_id\":\"${groupIds[0]}\"}")
        val ek = byLabel.getValue("EK7_set")["entry"]["body"]
        val hostA = PublicKeyData(KeyAlg.ED25519, unhex(keys["host-a"]["host_key"]["pub_hex"].s()))
        throwsCode("wrong_alg") { hostEncKeyAction("host-a", 1uL, hostA, ek["enc_sig"].s(), false, 1uL) }
        throwsCode("malformed") { hostEncKeyAction("host-a", 1uL, encKeyOf(ek["enc_key"]), "AAAA", false, 1uL) }
        throwsCode("malformed") { hostEncKeyAction("host-a", 1uL, encKeyOf(ek["enc_key"]), ek["enc_sig"].s() + "=", false, 1uL) }
    }
    // The address an app gives a group (designs/groups.md §2; the
    // vectors' `addresses`): through the export, and the log's own form,
    // which passes its live groups' addresses.
    check("device list: an address is made from a name") {
        val cases = mlog["addresses"].arr()
        check(cases.size >= 18) { "${cases.size} cases" }
        for (c in cases) eq(groupAddressFromName(c["name"].s(), strs(c["taken"])), c["address"].s(), c["name"].s())
        // P8_set's group has the address `atem`.
        val log = logAfter(listOf("P7_add_host_b", "P8_set"))
        eq(log.groupAddress("Atem"), "Atem-2")
        eq(log.groupAddress("Truck and Genie"), "Truck-and-Genie")
        eq(log.groupAddress("Atem"), groupAddressFromName("Atem", listOf("atem")))
    }
    // A service scope's `groups` are group ids (the SV7* vectors): the
    // builder writes their bodies and refuses what the verifier refuses, and
    // the log reads the grant back.
    check("device list: a service scope lists group ids") {
        var built = 0
        var refused = 0
        for (v in chained.filter { it["label"].s().startsWith("SV7_") }) {
            val label = v["label"].s()
            val reason = v.obj()["reason"] as String?
            // A set out of order: the builder sorts what it is given.
            if (reason == "array_not_canonical") continue
            val body = v["entry"]["body"]
            val scope = body["scope"].obj()
            val info = ServiceScopeInfo(strs(scope["hosts"]), scope["groups"]?.let { strs(it) }, scope["sessions"]?.let { strs(it) }, strs(scope["ops"]))
            val signedAt = body["signed_at"].l().toULong()
            fun action() = serviceSetRolesAction(body["device_id"].s(), info, body["expires_at"].l().toULong(), signedAt)
            if (reason != null) {
                refused++
                throwsCode(reason) { action() }
                continue
            }
            built++
            val log = logL()
            eq(log.draftEntry("dev-mac", signedAt, action()), v["jcs"], label)
            eq(log.extend(listOf(entry(label)), now).stop, null, label)
            eq(log.serviceGrant("svc-discord")!!.scope, info, label)
        }
        eq(built to refused, 3 to 5)
    }
    // What a host replays from an entry: its effects.
    check("device list: the effects name a group set or removed and a host's key") {
        fun effects(label: String): List<MembershipEffect> {
            val r = logAfter(strs(byLabel.getValue(label)["chain"])).evaluate(listOf(entry(label)), now)
            eq(r.stop, null, label)
            return r.effects
        }
        eq(effects("P8_set").contains(MembershipEffect.GroupSet(groupIds[0])), true, "P8_set")
        eq(effects("P10_remove").contains(MembershipEffect.GroupRemoved(groupIds[0])), true, "P10_remove")
        eq(effects("EK9_rotate_retire").contains(MembershipEffect.HostEncKeySet("host-a", true)), true, "EK9_rotate_retire")
    }
    check("device list: verifyHostEncSig binds every field of a host's enc_sig") {
        val ek = byLabel.getValue("EK7_set")["entry"]["body"]
        val sig = ek["enc_sig"].s()
        fun hostKey(name: String) = PublicKeyData(KeyAlg.ED25519, unhex(keys[name]["host_key"]["pub_hex"].s()))
        val key = encKeyOf(ek["enc_key"])
        fun verify(host: PublicKeyData, account: String, genesisHash: String, hostId: String, gen: ULong, enc: PublicKeyData, signature: String) =
            verifyHostEncSig(host, account, genesisHash, hostId, gen, enc, signature)
        eq(verify(hostKey("host-a"), account, genesis, "host-a", 1uL, key, sig), true)
        eq(verify(hostKey("host-b"), account, genesis, "host-a", 1uL, key, sig), false, "another host's key")
        eq(verify(hostKey("host-a"), "acct-other", genesis, "host-a", 1uL, key, sig), false, "account")
        eq(verify(hostKey("host-a"), account, "00".repeat(32), "host-a", 1uL, key, sig), false, "genesis")
        eq(verify(hostKey("host-a"), account, genesis, "host-b", 1uL, key, sig), false, "host id")
        eq(verify(hostKey("host-a"), account, genesis, "host-a", 2uL, key, sig), false, "generation")
        eq(verify(hostKey("host-a"), account, genesis, "host-a", 1uL, encKeyOf(byLabel.getValue("EK8_rotate")["entry"]["body"]["enc_key"]), sig), false, "key")
        val p256 = PublicKeyData(KeyAlg.P256, unhex(keys["dev-mac"]["auth"]["pub_hex"].s()))
        eq(verify(p256, account, genesis, "host-a", 1uL, key, sig), false, "a P-256 host key")
        eq(verify(hostKey("host-a"), account, genesis, "host-a", 1uL, PublicKeyData(KeyAlg.ED25519, key.raw), sig), false, "an Ed25519 enc_key")
        eq(verify(hostKey("host-a"), account, "not hex", "host-a", 1uL, key, sig), false, "a malformed genesis")
        eq(verify(hostKey("host-a"), account, genesis, "host-a", 1uL, key, "AAAA"), false, "a short signature")
        // Every enc_sig of the vectors whose binding fields parse (they carry
        // enc_sig_input_hex) verifies under the host key of its generation, but the bad one.
        for (v in chained.filter { it.obj().containsKey("enc_sig_input_hex") }) {
            val b = v["entry"]["body"]
            val gen = b["host_trust_gen"].l()
            eq(verify(hostKey(hostKeyName(b["host_id"].s(), gen)), account, genesis, b["host_id"].s(), gen.toULong(), encKeyOf(b["enc_key"]), b["enc_sig"].s()),
                v.obj()["reason"] != "bad_enc_sig", v["label"].s())
        }
    }
    // The verifier's own inventory: r9-vectors-delegated-wire's `verifier`,
    // what this binding's verifier reports about itself (session-v1 R9.2 "How
    // a verifier reports itself"; Atem's proposal, for Astation's
    // agreement): version 3, the fourteen actions, sorted by bytes (ASCII,
    // so String order), each once; every action the membership-log vectors
    // sign is one of them, but the unknown action of the U* vectors.
    val wireShapes = load("r9-vectors-delegated-wire")
    check("verifier inventory: version and known actions (R9.2)") {
        val ours = verifierInventory()
        eq(ours.version.toLong(), wireShapes["verifier"]["version"].l(), "version")
        eq(ours.actions, wireShapes["verifier"]["actions"].arr().map { it.s() }, "actions")
        eq(ours.version, 3u)
        eq(ours.actions.size, 14)
        for ((a, b) in ours.actions.zipWithNext()) if (a >= b) throw AssertionError("not sorted at $b")
        val unknown = setOf("group_archive", "Group-Archive")
        for (v in vectors) {
            val action = v["entry"]["body"]["action"].s()
            if ((action in ours.actions) == (action in unknown)) throw AssertionError("${v["label"].s()}: $action")
        }
        for (a in builtActions) if (a !in ours.actions) throw AssertionError("$a isn't listed")
    }
    // The device check's requirement of each unsigned body (session-v1 R9.2
    // "The device check's helper"; designs/groups.md §9):
    // r9-vectors-required-verifier's requirement, or its refusal as
    // Membership(membership_invalid, the case's reason).
    val requirements = load("r9-vectors-required-verifier")["cases"].arr()
    check("required verifier: the cases") { eq(requirements.size, 58) }
    for (value in requirements) {
        check("required verifier: ${value["label"].s()}") {
            if (value.obj()["reject"] == true) {
                try {
                    membershipRequiredVersion(value["body_json"].s())
                    throw AssertionError("invalid body accepted")
                } catch (e: AtemException.Membership) {
                    eq(e.code, "membership_invalid", "code")
                    eq(e.detail, value["reason"].s(), "reason")
                    eq(e.index, null, "index")
                }
            } else {
                val actual = membershipRequiredVersion(value["body_json"].s())
                val expected = value.obj()["requirement"]
                eq(actual, if (expected == null) null else VerifierRequirement(
                    expected["action"].s(), expected["minimum_version"].l().toUInt()))
            }
        }
    }
    // A member's verifier report (session-v1 R9.2 "How a verifier reports
    // itself"; agreed for implementation on Astation #101): each challenge
    // read or refused; each report verified, or refused as Report(code);
    // each builder case as a VerifierReportRequest (its body but the
    // process, which is this core's); the immutable request's finishes,
    // signed here with the JDK (another body, another member: refused); and
    // the synchronous signer through the app's provider.
    val vrep = load("r9-vectors-verifier-report")
    val p256N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    // A P-256 r||s with S low, as a report carries it.
    fun lowS(sig: ByteArray): ByteArray {
        val s = BigInteger(1, sig.copyOfRange(32, 64))
        if (s <= p256N.shiftRight(1)) return sig
        val t = p256N.subtract(s).toByteArray().let { it.copyOfRange(maxOf(0, it.size - 32), it.size) }
        return sig.copyOfRange(0, 32) + ByteArray(32 - t.size) + t
    }
    val reporters = JdkKeys()
    for (name in listOf("dev-phone", "dev-mac", "dev-desk", "svc-discord")) {
        val k = keys[name]["auth"]
        if (k["alg"].s() == "p256") reporters.addP256("$name/auth", unhex(k["secret_hex"].s()), unhex(k["pub_hex"].s()))
        else reporters.addEd25519("$name/auth", unhex(k["secret_hex"].s()), unhex(k["pub_hex"].s()))
    }
    fun vrepLog(c: Any?): MembershipLog {
        val at = HostClock(c["now_ms"].l().toULong(), 1000uL, "boot-1")
        val chain = c["chain"].arr().map { label -> Json.write(vrep["entries"].arr().first { it["label"] == label }["entry"]) }
        val log = MembershipLog.verify(account, genesis, l + chain, at)
        c.obj()["freeze"]?.let { log.extend(listOf(entry(it.s())), at) }
        return log
    }
    fun reportError(code: String, f: () -> Unit) {
        try {
            f()
        } catch (e: AtemException.Report) {
            eq(e.code, code, "code")
            return
        }
        throw AssertionError("expected Report($code), nothing thrown")
    }
    fun vrepOut(v: VerifiedReport): Map<String, Any?> = mapOf(
        "signer" to v.signer,
        "kind" to v.kind.name.lowercase(),
        "slot" to v.slot,
        "process" to v.process,
        "connection" to v.connection.toLong(),
        "head" to mapOf("seq" to v.head.seq.toLong(), "hash" to v.head.hash),
        "at_head" to v.atHead,
        "inventory" to mapOf("version" to v.inventory.version.toLong(), "actions" to v.inventory.actions),
        "expires_at" to v.expiresAt.toLong(),
    )
    fun vrepRequest(log: MembershipLog, c: Any?, challenge: Any?, slot: String, key: String) =
        VerifierReportRequest(log, Json.write(challenge), c["signer"].s(), slot, c["station"].s(), key, c["now_ms"].l().toULong())
    check("verifier report: challenges") {
        for (c in vrep["challenges"].arr()) {
            val fields = c.obj()["fields"]
            if (fields == null) {
                reportError(c["code"].s()) { parseVerifierReportChallenge(c["text"].s()) }
                continue
            }
            val r = parseVerifierReportChallenge(c["text"].s())
            eq(mapOf("signer" to r.signer, "slot" to r.slot, "origin" to r.origin, "connection" to r.connection.toLong(),
                "nonce" to r.nonce, "issued_at" to r.issuedAt.toLong(), "expires_at" to r.expiresAt.toLong()), fields, c["label"].s())
        }
        fun fresh(origin: String) = parseVerifierReportChallenge(
            verifierReportChallenge("member:dev-phone", "astation-ios", origin, 3uL, 1793264000000uL, 1793264030000uL))
        val one = fresh("https://Station-Dev.agora.build/")
        eq(one.origin, "https://station-dev.agora.build", "the Station normalized")
        if (one.nonce == fresh("https://station-dev.agora.build").nonce) throw AssertionError("a fresh nonce each time")
        reportError("malformed") {
            verifierReportChallenge("member:dev-phone", "astation-ios", "https://station-dev.agora.build", 3uL, 1793264000000uL, 1793264030001uL)
        }
    }
    check("verifier report: reports") {
        for (c in vrep["valid"].arr() + vrep["invalid"].arr()) {
            val verify = { verifyVerifierReport(vrepLog(c), c["report"].s(), Json.write(c["challenge"]), c["now_ms"].l().toULong()) }
            val expect = c.obj()["expect"]
            if (expect != null) eq(vrepOut(verify()), expect, c["label"].s())
            else reportError(c["code"].s()) { verify() }
        }
        // Among them: a native whose roles changed, a recovery still
        // waiting, and a high-S P-256 signature.
        val byCase = (vrep["valid"].arr() + vrep["invalid"].arr()).associateBy { it["label"].s() }
        eq(byCase.getValue("native_after_set_roles")["expect"]["at_head"], false, "native_after_set_roles")
        eq(byCase.getValue("pending_recovery_subject")["code"], "unknown_signer", "pending_recovery_subject")
        eq(byCase.getValue("high_s_signature")["code"], "bad_signature", "high_s_signature")
    }
    check("verifier report: the builder") {
        for (c in vrep["builder"].arr() + vrep["request"].arr()) {
            val build = { vrepRequest(vrepLog(c), c, c["challenge"], c["slot"].s(), "key") }
            val want = c.obj()["body_but_process"]
            if (want == null) {
                reportError(c["code"].s()) { build() }
                continue
            }
            val body = LinkedHashMap(Json.parse(build().bodyJson()).obj())
            eq(body.remove("process"), verifierReportProcess(), "${c["label"].s()}: this core's process")
            eq(body, want, c["label"].s())
        }
    }
    check("verifier report: the immutable request") {
        for (c in vrep["request"].arr()) {
            val log = vrepLog(c)
            val key = c["key"].s()
            val held = vrepRequest(log, c, c["challenge"], c["slot"].s(), key)
            val body = held.bodyJson()
            val sr = held.signRequest()
            eq(sr.purpose, SigningPurpose.VERIFIER_REPORT, "purpose")
            eq(sr.freshConfirmation, false, "no confirmation")
            eq(sr.label, c["sign_request"]["label"].s(), "label")
            eq(sr.keyId, key, "key")
            eq(sr.bodyJson, body, "the held body shown")
            eq(hex(sr.input), hex(encodeFields(listOf(utf8(sr.label), utf8(body)))), "input")
            for (f in c["finishes"].arr()) {
                val input = if (f["over"] == "held") sr.input else {
                    val slot = f["over"]["slot"].s()
                    val other = LinkedHashMap(c["challenge"].obj()).also { it["slot"] = slot }
                    vrepRequest(log, c, other, slot, key).signRequest().input
                }
                val signer = f["signed_with"].s()
                val raw = reporters.sign(SignRequest(signer, SigningPurpose.VERIFIER_REPORT, false, sr.label, input, null))
                val sig = if (reporters.publicKey(signer).alg == KeyAlg.P256) lowS(raw) else raw
                val code = f.obj()["code"]
                if (code == null) {
                    val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)
                    eq(held.finish(sig), "{\"body\":$body,\"sig\":\"$b64\"}", "${c["label"].s()} ${f["label"].s()}")
                } else reportError(code.s()) { held.finish(sig) }
            }
            eq(held.bodyJson(), body, "the held body never changes")
        }
    }
    check("verifier report: the synchronous signer, through the app's provider") {
        val c = vrep["request"][0]
        val log = vrepLog(c)
        val keysUsed = JdkKeys()
        val k = keys["dev-phone"]["auth"]
        keysUsed.addP256("dev-phone/auth", unhex(k["secret_hex"].s()), unhex(k["pub_hex"].s()))
        val report = signVerifierReport(keysUsed, log, Json.write(c["challenge"]), c["signer"].s(), c["slot"].s(), c["station"].s(), "dev-phone/auth", c["now_ms"].l().toULong())
        val v = verifyVerifierReport(log, report, Json.write(c["challenge"]), c["now_ms"].l().toULong())
        eq(v.process, verifierReportProcess(), "process")
        eq(keysUsed.requests.single().purpose, SigningPurpose.VERIFIER_REPORT, "purpose")
        eq(keysUsed.requests.single().freshConfirmation, false, "no confirmation")
        reportError("bad_signature") {
            signVerifierReport(reporters, log, Json.write(c["challenge"]), c["signer"].s(), c["slot"].s(), c["station"].s(), "dev-mac/auth", c["now_ms"].l().toULong())
        }
    }
    // A manager's signer report (host-work-v1 §11.1 "The signer report";
    // Astation #114 item 4): each challenge read or refused; each report
    // verified with its exported records and roster (v2), or refused as
    // Report(code); each builder case as a SignerReportRequest (its body but
    // the process and the roster's hash, which are this core's: the hash
    // recomputed here over the case's roster and this core's process); the
    // immutable request's finishes, signed here with the JDK (another body,
    // another member: refused); and the synchronous signer through the app's
    // provider.
    val srep = load("r9-vectors-signer-report")
    fun srepLog(c: Any?): MembershipLog {
        val at = HostClock(c["now_ms"].l().toULong(), 1000uL, "boot-1")
        val chain = c["chain"].arr().map { label -> Json.write(srep["entries"].arr().first { it["label"] == label }["entry"]) }
        val log = MembershipLog.verify(account, genesis, l + chain, at)
        c.obj()["freeze"]?.let { log.extend(listOf(entry(it.s())), at) }
        return log
    }
    fun recoveryOut(r: SignerReportRecovery): Map<String, Any?> = mapOf(
        "generation" to r.generation,
        "plan_id" to r.planId,
        "candidate_feed_id" to r.candidateFeedId,
        "source_hash" to r.sourceHash,
        "evidence_hash" to r.evidenceHash,
    )
    fun recoveryIn(r: Any?) = SignerReportRecovery(
        r["generation"].s(), r["plan_id"].s(), r["candidate_feed_id"].s(), r["source_hash"].s(), r["evidence_hash"].s(),
    )
    // A builder case's journal: its roster the file's ids, then this core's
    // own process when the case's own_process says so.
    fun journalIn(c: Any?): SignerJournalView {
        val j = c["journal"]
        val own = if (c["own_process"] == true) listOf(verifierReportProcess()) else emptyList()
        return SignerJournalView(
            j["id"].s(), j["since"].l().toULong(), j["revision"].l().toULong(),
            j["records"].arr().map { it.s() }, j["drafts"].arr().map { it.s() },
            j["processes"].arr().map { it.s() } + own,
        )
    }
    // SHA-256(enc(["atem-signer-report-processes-v1", p1…pn])) over the raw
    // ids sorted by bytes.
    fun processesHash(ids: List<String>): String {
        val raw = ids.map { Base64.getUrlDecoder().decode(it) }.sortedWith { a, b -> java.util.Arrays.compareUnsigned(a, b) }
        return hex(MessageDigest.getInstance("SHA-256").digest(encodeFields(listOf(utf8("atem-signer-report-processes-v1")) + raw)))
    }
    fun srepOut(v: VerifiedSignerReport): Map<String, Any?> = mapOf(
        "signer" to v.signer,
        "slot" to v.slot,
        "process" to v.process,
        "connection" to v.connection.toLong(),
        "head" to mapOf("seq" to v.head.seq.toLong(), "hash" to v.head.hash),
        "at_head" to v.atHead,
        "recovery" to recoveryOut(v.recovery),
        "journal" to mapOf(
            "id" to v.journal.id, "since" to v.journal.since.toLong(), "revision" to v.journal.revision.toLong(),
            "records" to v.journal.records.toLong(), "records_hash" to v.journal.recordsHash,
            "drafts" to v.journal.drafts.toLong(), "drafts_hash" to v.journal.draftsHash,
            "processes" to v.journal.processes.toLong(), "processes_hash" to v.journal.processesHash,
        ),
        "records" to v.records,
        "processes" to v.processes,
    )
    fun srepRequest(log: MembershipLog, c: Any?, challenge: Any?, slot: String, key: String) =
        SignerReportRequest(log, Json.write(challenge), c["signer"].s(), slot, c["station"].s(), journalIn(c), key, c["now_ms"].l().toULong())
    check("signer report: challenges") {
        for (c in srep["challenges"].arr()) {
            val fields = c.obj()["fields"]
            if (fields == null) {
                reportError(c["code"].s()) { parseSignerReportChallenge(c["text"].s()) }
                continue
            }
            val r = parseSignerReportChallenge(c["text"].s())
            eq(mapOf("signer" to r.signer, "slot" to r.slot, "origin" to r.origin, "connection" to r.connection.toLong(),
                "nonce" to r.nonce, "issued_at" to r.issuedAt.toLong(), "expires_at" to r.expiresAt.toLong(),
                "recovery" to recoveryOut(r.recovery)), fields, c["label"].s())
        }
        val recovery = recoveryIn(srep["challenges"][0]["fields"]["recovery"])
        fun fresh(origin: String) = parseSignerReportChallenge(
            signerReportChallenge("member:dev-phone", "astation-ios", origin, 3uL, 1793264000000uL, 1793264030000uL, recovery))
        val one = fresh("https://Station-Dev.agora.build/")
        eq(one.origin, "https://station-dev.agora.build", "the Station normalized")
        eq(one.recovery, recovery, "the recovery echoed")
        if (one.nonce == fresh("https://station-dev.agora.build").nonce) throw AssertionError("a fresh nonce each time")
        reportError("malformed") {
            signerReportChallenge("member:dev-phone", "astation-ios", "https://station-dev.agora.build", 3uL, 1793264000000uL, 1793264030000uL,
                recovery.copy(generation = "07"))
        }
        reportError("malformed") {
            signerReportChallenge("service:svc-discord", "astation-ios", "https://station-dev.agora.build", 3uL, 1793264000000uL, 1793264030000uL, recovery)
        }
    }
    check("signer report: reports") {
        for (c in srep["valid"].arr() + srep["invalid"].arr()) {
            val verify = {
                verifySignerReport(srepLog(c), c["report"].s(), Json.write(c["challenge"]), c["exported"].arr().map { it.s() },
                    c["exported_processes"].arr().map { it.s() }, c["now_ms"].l().toULong())
            }
            val expect = c.obj()["expect"]
            if (expect != null) eq(srepOut(verify()), expect, c["label"].s())
            else reportError(c["code"].s()) { verify() }
        }
        // Among them: a body in signing with no saved signature, a native
        // that never held manage, and a high-S P-256 signature.
        val byCase = (srep["valid"].arr() + srep["invalid"].arr()).associateBy { it["label"].s() }
        eq(byCase.getValue("records_possibly_signed")["code"], "records_mismatch", "records_possibly_signed")
        eq(byCase.getValue("not_a_manager")["code"], "not_a_manager", "not_a_manager")
        eq(byCase.getValue("high_s_signature")["code"], "bad_signature", "high_s_signature")
        eq(byCase.getValue("processes_own_absent")["code"], "processes_mismatch", "processes_own_absent")
        eq(byCase.getValue("v1_report")["code"], "malformed", "v1_report")
    }
    check("signer report: the builder") {
        for (c in srep["builder"].arr() + srep["request"].arr()) {
            val build = { srepRequest(srepLog(c), c, c["challenge"], c["slot"].s(), "key") }
            val want = c.obj()["body_but_process"]
            if (want == null) {
                reportError(c["code"].s()) { build() }
                continue
            }
            val body = LinkedHashMap(Json.parse(build().bodyJson()).obj())
            eq(body.remove("process"), verifierReportProcess(), "${c["label"].s()}: this core's process")
            val journal = LinkedHashMap(body.getValue("journal").obj())
            eq(journal.remove("processes_hash"), processesHash(journalIn(c).processes), "${c["label"].s()}: the roster's hash")
            body["journal"] = journal
            eq(body, want, c["label"].s())
        }
    }
    check("signer report: the plan predicate") {
        // signerReportPlanRecord: InPlan or NotInPlan(reason), or
        // Report(code); every reason among them.
        val reasons = sortedSetOf<String>()
        for (c in srep["plan_predicate"].arr()) {
            val judge = { signerReportPlanRecord(srepLog(c), c["body"].s(), c["member"].s(), c["origin"].s()) }
            val code = c.obj()["code"]
            if (code != null) {
                reportError(code.s()) { judge() }
                continue
            }
            val want = if (c["in_plan"] == true) SignerPlanRecord.InPlan else SignerPlanRecord.NotInPlan(c["reason"].s())
            eq(judge(), want, c["label"].s())
            if (c["in_plan"] != true) reasons.add(c["reason"].s())
        }
        eq(reasons.toList(), listOf("another_account", "another_genesis", "another_origin", "another_signer"), "every reason")
    }
    check("signer report: the immutable request") {
        for (c in srep["request"].arr()) {
            val log = srepLog(c)
            val key = c["key"].s()
            val held = srepRequest(log, c, c["challenge"], c["slot"].s(), key)
            val body = held.bodyJson()
            val sr = held.signRequest()
            eq(sr.purpose, SigningPurpose.SIGNER_REPORT, "purpose")
            eq(sr.freshConfirmation, true, "a fresh confirmation")
            eq(sr.label, c["sign_request"]["label"].s(), "label")
            eq(sr.keyId, key, "key")
            eq(sr.bodyJson, body, "the held body shown")
            eq(hex(sr.input), hex(encodeFields(listOf(utf8(sr.label), utf8(body)))), "input")
            for (f in c["finishes"].arr()) {
                val input = if (f["over"] == "held") sr.input else {
                    val slot = f["over"]["slot"].s()
                    val other = LinkedHashMap(c["challenge"].obj()).also { it["slot"] = slot }
                    srepRequest(log, c, other, slot, key).signRequest().input
                }
                val signer = f["signed_with"].s()
                val raw = reporters.sign(SignRequest(signer, SigningPurpose.SIGNER_REPORT, true, sr.label, input, null))
                val sig = if (reporters.publicKey(signer).alg == KeyAlg.P256) lowS(raw) else raw
                val code = f.obj()["code"]
                if (code == null) {
                    val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)
                    eq(held.finish(sig), "{\"body\":$body,\"sig\":\"$b64\"}", "${c["label"].s()} ${f["label"].s()}")
                } else reportError(code.s()) { held.finish(sig) }
            }
            eq(held.bodyJson(), body, "the held body never changes")
        }
    }
    check("signer report: the synchronous signer, through the app's provider") {
        val c = srep["request"][0]
        val log = srepLog(c)
        val keysUsed = JdkKeys()
        val k = keys["dev-phone"]["auth"]
        keysUsed.addP256("dev-phone/auth", unhex(k["secret_hex"].s()), unhex(k["pub_hex"].s()))
        val report = signSignerReport(keysUsed, log, Json.write(c["challenge"]), c["signer"].s(), c["slot"].s(), c["station"].s(),
            journalIn(c), "dev-phone/auth", c["now_ms"].l().toULong())
        val records = listOf("phone_revoke", "phone_interrupt", "phone_plain_revoke").map { label ->
            canonicalJson(Json.write(srep["records"].arr().first { it["label"] == label }["record"]))
        }
        val roster = journalIn(c).processes
        val v = verifySignerReport(log, report, Json.write(c["challenge"]), records, roster, c["now_ms"].l().toULong())
        eq(v.process, verifierReportProcess(), "process")
        eq(v.journal.records, 3uL, "records")
        eq(v.journal.processes, roster.size.toULong(), "processes")
        eq(v.processes.contains(verifierReportProcess()), true, "its own process in the verified roster")
        reportError("processes_mismatch") {
            verifySignerReport(log, report, Json.write(c["challenge"]), records, listOf(verifierReportProcess()), c["now_ms"].l().toULong())
        }
        eq(keysUsed.requests.single().purpose, SigningPurpose.SIGNER_REPORT, "purpose")
        eq(keysUsed.requests.single().freshConfirmation, true, "a fresh confirmation")
        reportError("bad_signature") {
            signSignerReport(reporters, log, Json.write(c["challenge"]), c["signer"].s(), c["slot"].s(), c["station"].s(),
                journalIn(c), "dev-mac/auth", c["now_ms"].l().toULong())
        }
    }
    // A manager's Station binding proof (delegated host-work III.5 (b);
    // Atem's answer on #120 comment 7207827118): Astation's three posted
    // examples through the encoding exports (each challenge read, its
    // digest, both signatures); each challenge read or refused, and a
    // Station's fresh one; each proof verified, or refused as Report(code);
    // each builder case as a StationBindingRequest (its body the challenge);
    // the immutable request's finishes, signed here with the JDK (another
    // body, another member: refused); and the synchronous signer through the
    // app's provider.
    val sbind = load("r9-vectors-station-binding")
    fun sbindLog(c: Any?): MembershipLog {
        val at = HostClock(c["now_ms"].l().toULong(), 1000uL, "boot-1")
        val chain = c["chain"].arr().map { label -> Json.write(sbind["entries"].arr().first { it["label"] == label }["entry"]) }
        val log = MembershipLog.verify(account, genesis, l + chain, at)
        c.obj()["freeze"]?.let { log.extend(listOf(entry(it.s())), at) }
        return log
    }
    fun sbindExpected(e: ExpectedBinding): Map<String, Any?> = when (e) {
        is ExpectedBinding.NeverBound -> mapOf("state" to "never_bound")
        is ExpectedBinding.Bound -> mapOf("state" to "bound", "binding_id" to e.bindingId, "version" to e.version.toLong(), "owner" to e.owner)
        is ExpectedBinding.Unbound -> mapOf("state" to "unbound", "binding_id" to e.bindingId, "version" to e.version.toLong(), "owner" to e.owner)
        is ExpectedBinding.Released -> mapOf("state" to "released", "binding_id" to e.bindingId, "version" to e.version.toLong(), "owner" to e.owner)
    }
    fun sbindChallenge(c: StationBindingChallenge): Map<String, Any?> = mapOf(
        "type" to "atem-station-binding",
        "v" to 1L,
        "action" to c.action.name.lowercase(),
        "origin" to c.origin,
        "issuer" to c.issuer,
        "subject" to c.subject,
        "auth_time" to c.authTime.toLong(),
        "account_id" to c.accountId,
        "genesis_hash" to c.genesisHash,
        "head" to mapOf("seq" to c.head.seq.toLong(), "hash" to c.head.hash),
        "signer" to c.signer,
        "expected_binding" to sbindExpected(c.expectedBinding),
        "nonce" to c.nonce,
        "issued_at" to c.issuedAt.toLong(),
        "expires_at" to c.expiresAt.toLong(),
    )
    fun sbindOut(v: VerifiedStationBinding): Map<String, Any?> = mapOf(
        "action" to v.action.name.lowercase(),
        "signer" to v.signer,
        "head" to mapOf("seq" to v.head.seq.toLong(), "hash" to v.head.hash),
        "at_head" to v.atHead,
        "account_id" to v.accountId,
        "genesis_hash" to v.genesisHash,
        "issuer" to v.issuer,
        "subject" to v.subject,
        "auth_time" to v.authTime.toLong(),
        "expected_binding" to sbindExpected(v.expectedBinding),
        "nonce" to v.nonce,
        "expires_at" to v.expiresAt.toLong(),
    )
    fun sbindClaims(e: Any?) = AuthClaims(e["issuer"].s(), e["subject"].s(), e["auth_time"].l().toULong())
    fun sbindRequest(log: MembershipLog, c: Any?, challenge: Any?, key: String) =
        StationBindingRequest(log, Json.write(challenge), c["signer"].s(), c["station"].s(), sbindClaims(c["expected"]), key, c["now_ms"].l().toULong())
    check("station binding: Astation's examples") {
        for (c in sbind["external"]["cases"].arr()) {
            eq(sbindChallenge(parseStationBindingChallenge(Json.write(c["challenge"]))), c["challenge"], c["challenge"]["action"].s())
            val body = utf8(canonicalJson(Json.write(c["challenge"])))
            val digest = hex(MessageDigest.getInstance("SHA-256").digest(signingInput(SignLabelKind.STATION_BINDING, body)))
            eq(digest, c["signing_input_sha256"].s(), "digest")
            for (k in sbind["external"]["public_keys"].arr()) {
                val alg = k["alg"].s()
                val key = PublicKeyData(if (alg == "ed25519") KeyAlg.ED25519 else KeyAlg.P256, b64u(k["pub"].s()))
                val sig = b64u(c["${alg}_sig"].s())
                verifySignature(key, SignLabelKind.STATION_BINDING, body, sig)
                throwsCode("bad_signature") { verifySignature(key, SignLabelKind.SIGNER_REPORT, body, sig) }
            }
        }
    }
    check("station binding: challenges") {
        for (c in sbind["challenges"].arr()) {
            val fields = c.obj()["fields"]
            if (fields == null) reportError(c["code"].s()) { parseStationBindingChallenge(c["text"].s()) }
            else eq(sbindChallenge(parseStationBindingChallenge(c["text"].s())), fields, c["label"].s())
        }
        val g = sbind["valid"][0]["challenge"]
        val head = LogHead(g["head"]["seq"].l().toULong(), g["head"]["hash"].s())
        fun fresh(origin: String, action: BindingAction, expected: ExpectedBinding, expiresAt: ULong) = stationBindingChallenge(
            action, origin, sbindClaims(g), g["account_id"].s(), g["genesis_hash"].s(), head, g["signer"].s(), expected,
            g["issued_at"].l().toULong(), expiresAt)
        val expires = g["expires_at"].l().toULong()
        val one = fresh("https://Station-Dev.agora.build/", BindingAction.BIND, ExpectedBinding.NeverBound, expires)
        eq(canonicalJson(one), one, "canonical JSON")
        val a = parseStationBindingChallenge(one)
        eq(a.origin, "https://station-dev.agora.build", "the Station normalized")
        if (a.nonce == parseStationBindingChallenge(fresh(g["origin"].s(), BindingAction.BIND, ExpectedBinding.NeverBound, expires)).nonce) {
            throw AssertionError("a fresh nonce each time")
        }
        eq(LinkedHashMap(sbindChallenge(a)).also { it["nonce"] = g["nonce"] }, g, "the vectors' bind but its nonce")
        reportError("malformed") { fresh(g["origin"].s(), BindingAction.BIND, ExpectedBinding.NeverBound, expires + 1uL) }
        reportError("malformed") { fresh(g["origin"].s(), BindingAction.TRANSFER, ExpectedBinding.NeverBound, expires) }
        reportError("malformed") {
            fresh(g["origin"].s(), BindingAction.UNBIND, ExpectedBinding.Bound("bind-0001", 1uL, "ab00000000000000000000000009"), expires)
        }
    }
    check("station binding: proofs") {
        for (c in sbind["valid"].arr() + sbind["invalid"].arr()) {
            val verify = { verifyStationBinding(sbindLog(c), c["proof"].s(), Json.write(c["challenge"]), c["now_ms"].l().toULong()) }
            val expect = c.obj()["expect"]
            if (expect != null) eq(sbindOut(verify()), expect, c["label"].s())
            else reportError(c["code"].s()) { verify() }
        }
        val byCase = (sbind["valid"].arr() + sbind["invalid"].arr()).associateBy { it["label"].s() }
        eq(byCase.getValue("demoted_manager")["code"], "not_a_manager", "demoted_manager")
        eq(byCase.getValue("high_s_signature")["code"], "bad_signature", "high_s_signature")
        eq(byCase.getValue("unbind_p256")["expect"]["action"], "unbind", "unbind_p256")
    }
    check("station binding: the builder") {
        for (c in sbind["builder"].arr() + sbind["request"].arr()) {
            val build = { sbindRequest(sbindLog(c), c, c["challenge"], "key") }
            val want = c.obj()["body_json"]
            if (want == null) {
                reportError(c["code"].s()) { build() }
                continue
            }
            val request = build()
            eq(request.bodyJson(), want, c["label"].s())
            eq(sbindChallenge(request.challenge()), c["challenge"], "${c["label"].s()}: the challenge shown")
        }
    }
    check("station binding: the immutable request") {
        for (c in sbind["request"].arr()) {
            val log = sbindLog(c)
            val key = c["key"].s()
            val held = sbindRequest(log, c, c["challenge"], key)
            val body = held.bodyJson()
            val sr = held.signRequest()
            eq(sr.purpose, SigningPurpose.STATION_BINDING, "purpose")
            eq(sr.freshConfirmation, true, "a fresh confirmation")
            eq(sr.label, c["sign_request"]["label"].s(), "label")
            eq(sr.keyId, key, "key")
            eq(sr.bodyJson, body, "the held body shown")
            eq(hex(sr.input), hex(encodeFields(listOf(utf8(sr.label), utf8(body)))), "input")
            for (f in c["finishes"].arr()) {
                val input = if (f["over"] == "held") sr.input else {
                    val other = LinkedHashMap(c["challenge"].obj()).also { it["nonce"] = f["over"]["nonce"] }
                    sbindRequest(log, c, other, key).signRequest().input
                }
                val signer = f["signed_with"].s()
                val raw = reporters.sign(SignRequest(signer, SigningPurpose.STATION_BINDING, true, sr.label, input, null))
                val sig = if (reporters.publicKey(signer).alg == KeyAlg.P256) lowS(raw) else raw
                val code = f.obj()["code"]
                if (code == null) {
                    val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)
                    eq(held.finish(sig), "{\"body\":$body,\"sig\":\"$b64\"}", "${c["label"].s()} ${f["label"].s()}")
                } else reportError(code.s()) { held.finish(sig) }
            }
            eq(held.bodyJson(), body, "the held body never changes")
        }
    }
    check("station binding: the synchronous signer, through the app's provider") {
        val c = sbind["request"][0]
        val log = sbindLog(c)
        val keysUsed = JdkKeys()
        val k = keys["dev-phone"]["auth"]
        keysUsed.addP256("dev-phone/auth", unhex(k["secret_hex"].s()), unhex(k["pub_hex"].s()))
        val proof = signStationBinding(keysUsed, log, Json.write(c["challenge"]), c["signer"].s(), c["station"].s(),
            sbindClaims(c["expected"]), "dev-phone/auth", c["now_ms"].l().toULong())
        val v = verifyStationBinding(log, proof, Json.write(c["challenge"]), c["now_ms"].l().toULong())
        eq(v.atHead, true, "at the head")
        eq(keysUsed.requests.single().purpose, SigningPurpose.STATION_BINDING, "purpose")
        eq(keysUsed.requests.single().freshConfirmation, true, "a fresh confirmation")
        reportError("bad_signature") {
            signStationBinding(reporters, log, Json.write(c["challenge"]), c["signer"].s(), c["station"].s(),
                sbindClaims(c["expected"]), "dev-mac/auth", c["now_ms"].l().toULong())
        }
    }
    check("device list: a manager signs each action under a purpose that names it (R9.6 rule 4)") {
        val mac = JdkKeys()
        mac.addP256("dev-mac/auth", unhex(keys["dev-mac"]["auth"]["secret_hex"].s()), unhex(keys["dev-mac"]["auth"]["pub_hex"].s()))
        // L plus host-b (P7_add_host_b), so a group can hold two hosts.
        val log = logAfter(listOf("P7_add_host_b"))
        val ek = byLabel.getValue("EK7_set")["entry"]["body"]
        val at = 1_793_620_800_000uL
        val group = GroupInfo(groupIds[1], "Truck and Genie", log.groupAddress("Truck and Genie"), listOf("host-b", "host-a"), true, null)
        val steps = listOf(
            Triple(groupSetAction(group, at + 8000uL), SigningPurpose.GROUP, "group_set"),
            Triple(hostEncKeyAction("host-a", 1uL, encKeyOf(ek["enc_key"]), ek["enc_sig"].s(), false, at + 9000uL), SigningPurpose.HOST_ENC_KEY, "host_enc_key"),
            Triple(groupRemoveAction(group.id, at + 10000uL), SigningPurpose.GROUP, "group_remove"))
        for ((action, purpose, name) in steps) {
            eq(log.checkChange(action, at), null, name)
            val body = log.draftEntry("dev-mac", at, action)
            val p = EntryPublisher()
            p.prepare(log, body)
            p.sign(mac, "dev-mac/auth", null)
            val sent = mac.requests.last()
            eq(sent.purpose, purpose, name)
            eq(sent.freshConfirmation, true, "$name: a fresh confirmation")
            eq(sent.bodyJson, body, "$name: the confirmed body")
            eq(sent.label, "atem-membership-entry-v1", name)
            eq(p.replyStored(log, now) is PublishOutcome.Committed, true, name)
            p.destroy()
            if (name == "group_set") {
                // The two hosts are in one live group whose messaging is on.
                eq(log.mayMessage("host-a", "host-b"), true, name)
                eq(log.groupAddress("Truck and Genie"), "Truck-and-Genie-2", name)
            }
        }
        eq(log.head().seq, 10uL)
        // The group is gone for good; host-a has its key.
        eq(log.groups().isEmpty(), true)
        eq(log.groupRemoved(group.id), true)
        eq(log.mayMessage("host-a", "host-b"), false)
        eq(log.groupAddress("Truck and Genie"), "Truck-and-Genie")
        val keysOf = log.hostEncKey("host-a")!!
        eq(keysOf.current.encKid, encKid(encKeyOf(ek["enc_key"])))
        eq(keysOf.previous, null)
    }

    // ---------------------------- delegated host work: control records
    // r9-vectors-host-work-control: every record parses and verifies on each
    // of its chains as `checks` says (or its parse refuses it,
    // `parse_error`); the builders reproduce it byte for byte (a software
    // store, or the signing input and a signature); every sequence runs
    // through a ControlStateHandle (from its `initial` state when it has
    // one) with each step's per-effect results, the standing of its
    // record's principal and the parts it touched, and the state it leaves,
    // whole and in parts per principal (a handle never changes, so a failed
    // commit loses no effect); and a provider is asked under the purpose
    // the record's signer gives.
    val ctl = load("r9-vectors-host-work-control")
    for (e in ctl["entries"].arr()) carried[e["label"].s()] = e
    val ctlRecords = ctl["records"].arr()
    val ctlByLabel = ctlRecords.associateBy { it["label"].s() }
    val controlFields = setOf("type", "v", "account_id", "genesis_hash", "origin", "feed_id", "principal", "principal_key",
        "signer", "action", "interrupt_running", "record_id", "issued_at", "about")
    // The typed body of a record's body JSON (null for a body it can't
    // express: a field the body doesn't have, or one it requires missing).
    fun controlBodyOf(b: Any?): ControlRecordBody? {
        val o = b.obj()
        if (!controlFields.containsAll(o.keys)) return null
        return ControlRecordBody(
            accountId = o["account_id"].s(),
            genesisHash = o["genesis_hash"].s(),
            origin = o["origin"] as? String ?: return null,
            feedId = o["feed_id"] as? String ?: return null,
            principal = o["principal"].s(),
            principalKey = o["principal_key"] as? String ?: return null,
            signer = o["signer"].s(),
            action = o["action"].s(),
            interruptRunning = o["interrupt_running"] as Boolean?,
            recordId = o["record_id"].s(),
            issuedAt = o["issued_at"].l().toULong(),
            integrationId = o["about"].obj()["integration_id"] as? String ?: return null,
            by = o["about"]["by"].s())
    }
    // A test key by name: a member's auth key.
    fun testKeyOf(name: String): Triple<KeyAlg, ByteArray, ByteArray> {
        val k = keys[name]["auth"]
        val alg = if (k["alg"].s() == "p256") KeyAlg.P256 else KeyAlg.ED25519
        return Triple(alg, unhex(k["pub_hex"].s()), unhex(k["secret_hex"].s()))
    }
    fun verdictOf(chain: Any?, got: ControlCheckInfo): Map<String, Any?> = when (got) {
        is ControlCheckInfo.Valid -> linkedMapOf<String, Any?>("chain" to chain, "verdict" to "valid", "signer" to got.signer)
            .also { v -> got.keySeq?.let { v["key_seq"] = it.toLong() } }
        is ControlCheckInfo.Pending -> mapOf("chain" to chain, "verdict" to "pending", "reason" to got.reason)
        is ControlCheckInfo.Refused -> mapOf("chain" to chain, "verdict" to "refused", "reason" to got.reason)
    }
    check("control records: every record parses and verifies on its chains as the vectors say") {
        var verdicts = 0
        // A service's auth_key: the file's `services` (svc-discord), else the
        // service_add among its own entries (svc-other, SO7).
        fun serviceKey(principal: String): Any? {
            val id = principal.removePrefix("service:")
            return ctl["services"].obj()[id]?.get("auth_key")
                ?: ctl["entries"].arr().map { it["entry"]["body"]["member"] }.first { it != null && it["device_id"] == id }["auth_key"]
        }
        for (r in ctlRecords) {
            val label = r["label"].s()
            val json = Json.write(r["record"])
            val parseError = r.obj()["parse_error"]
            if (parseError != null) {
                throwsCode(parseError.s()) { parseControlRecord(json) }
                throwsCode(parseError.s()) { verifyControlRecord(logL(), json) }
                continue
            }
            eq(parseControlRecord(json), controlBodyOf(r["record"]["body"]), "$label body")
            val info = signedObjectInfo(json)
            eq(info.bodyJcs, r["jcs"], label)
            eq(hex(info.signingInput), r["signing_input_hex"], label)
            eq(hex(signingInput(SignLabelKind.HOST_WORK_CONTROL, utf8(r["jcs"].s()))), r["signing_input_hex"], label)
            if (r.obj().containsKey("r9_svc")) {
                val svc = serviceKey(r["record"]["body"]["principal"].s())
                eq(serviceKeyFingerprint(PublicKeyData(KeyAlg.ED25519, b64u(svc["pub"].s()))), r["r9_svc"], label)
                eq(r["record"]["body"]["principal_key"] == r["r9_svc"], r["checks"][0]["reason"] != "key_mismatch", "$label principal_key")
            }
            for (c in r["checks"].arr()) {
                val log = logAfter(strs(c["chain"]))
                val got = verifyControlRecord(log, json)
                eq(verdictOf(c["chain"], got), c.obj(), "$label on ${c["chain"]}")
                if (got is ControlCheckInfo.Valid) eq(got.head, log.head(), label)
                verdicts++
            }
        }
        check(verdicts >= 52) { "$verdicts verdicts" }
    }
    check("control records: the builders reproduce every record; a body the parse refuses is refused") {
        var built = 0
        val unbuilt = ArrayList<String>()
        for (r in ctlRecords) {
            val label = r["label"].s()
            val body = controlBodyOf(r["record"]["body"])
            if (body == null) {
                // An unknown field, or no feed or integration.
                check(r.obj()["parse_error"] in setOf<Any?>("unknown_field", "malformed")) { "$label: ${r.obj()["parse_error"]}" }
                unbuilt.add(label)
                continue
            }
            val (alg, pub, secret) = testKeyOf(r["signed_with"].s())
            val store = SoftwareKeyStore()
            if (alg == KeyAlg.P256) store.insertP256("k", secret) else store.insertEd25519("k", secret)
            val parseError = r.obj()["parse_error"]
            if (parseError != null) {
                throwsCode(parseError.s()) { buildControlRecord(store.provider(), "k", body) }
                throwsCode(parseError.s()) { controlRecordSigningInput(body) }
                continue
            }
            eq(hex(controlRecordSigningInput(body)), r["signing_input_hex"], label)
            val sig = b64u(r["record"]["sig"].s())
            if (r["checks"][0]["reason"] == "bad_signature") {
                throwsCode("bad_signature") { controlRecordWithSignature(body, PublicKeyData(alg, pub), sig) }
                continue
            }
            val canonical = canonicalJson(Json.write(r["record"]))
            eq(controlRecordWithSignature(body, PublicKeyData(alg, pub), sig), canonical, label)
            eq(buildControlRecord(store.provider(), "k", body), canonical, label)
            built++
        }
        check(built >= 44) { "$built built" }
        eq(unbuilt, listOf("P3_no_feed", "P4_unknown_field", "P6_no_integration_id"))
    }
    fun controlActionOf(a: ControlHostAction): Map<String, Any?> = when (a) {
        is ControlHostAction.Revoke -> mapOf("type" to "revoke", "principal" to a.principal)
        is ControlHostAction.Hold -> mapOf("type" to "hold", "principal" to a.principal)
        is ControlHostAction.Release -> mapOf("type" to "release", "principal" to a.principal)
        is ControlHostAction.Interrupt -> mapOf("type" to "interrupt", "principal" to a.principal, "revocation" to a.revocation)
        is ControlHostAction.Cover -> mapOf("type" to "cover", "principal" to a.principal, "origin" to a.origin, "feed_id" to a.feedId)
    }
    // An effect as the vectors write it: `why` (O5) only when there is one.
    fun controlEffectOf(e: ControlEffectResult): Map<String, Any?> {
        val m = linkedMapOf<String, Any?>("effect" to e.effect.name.lowercase(), "result" to e.result.name.lowercase())
        e.why?.let { m["why"] = it }
        return m
    }
    fun controlAppliedOf(a: ControlApplied): Map<String, Any?> {
        val m = linkedMapOf<String, Any?>(
            "result" to a.result.name.lowercase(),
            "effects" to a.effects.map(::controlEffectOf),
            "actions" to a.actions.map(::controlActionOf),
            "evidence" to a.evidence)
        // Why it is pending, refused or evidence: present exactly then.
        a.why?.let { m["why"] = it }
        return m
    }
    fun ctlPos(p: Any?): ControlFeedPos? =
        p?.let { ControlFeedPos(it["origin"].s(), it["feed_id"].s(), it["feed_seq"].l().toULong()) }
    fun controlStandingOf(s: ControlStanding): Map<String, Any?> {
        val m = linkedMapOf<String, Any?>("held" to s.held, "interrupted" to s.interrupted)
        s.revoked?.let { m["revoked"] = it }
        s.coverage?.let { m["coverage"] = mapOf("origin" to it.origin, "feed_id" to it.feedId) }
        return m
    }
    fun controlPartsOf(state: ControlStateHandle): List<ControlStatePart> =
        state.principals().map { ControlStatePart(it, state.part(it)!!) }
    check("control records: every sequence's per-effect results, standing and state through ControlStateHandle") {
        for (q in ctl["sequences"].arr()) {
            val label = q["label"].s()
            val initial = q.obj()["initial"]
            var state = if (initial == null) ControlStateHandle(logL())
                else ControlStateHandle.fromJson(logL(), canonicalJson(Json.write(initial)))
            q["steps"].arr().forEachIndexed { i, step ->
                val r = ctlByLabel.getValue(step["record"].s())
                val principal = r["record"]["body"]["principal"].s()
                val record = Json.write(r["record"])
                val t = state.apply(record, logAfter(strs(step["chain"])), ctlPos(step.obj()["pos"]))
                eq(controlAppliedOf(t.applied), step["expect"].obj(), "$label step ${i + 1}")
                eq(controlStandingOf(t.next.standing(principal)), step["standing"].obj(), "$label step ${i + 1} standing")
                val changed = state.part(principal) != t.next.part(principal)
                eq(t.touched, if (changed) listOf(principal) else emptyList(), "$label step ${i + 1} touched")
                state = t.next
            }
            val text = canonicalJson(Json.write(q["state"]))
            eq(state.toJson(), text, label)
            eq(ControlStateHandle.fromJson(logL(), text).toJson(), text, label)
            eq(controlStateFromParts(logL(), controlPartsOf(state)).state.toJson(), text, "$label from its parts")
        }
        // Only its own device list's state, exactly as written.
        val text = canonicalJson(Json.write(ctl["sequences"][0]["state"]))
        throwsCode("account_mismatch") { ControlStateHandle.fromJson(logL(), text.replace("\"acct-test-1\"", "\"acct-other\"")) }
        throwsCode("unsupported_version") { ControlStateHandle.fromJson(logL(), text.replace("\"v\":2", "\"v\":1")) }
        throwsCode("malformed") { ControlStateHandle.fromJson(logL(), "[") }
    }
    check("control records: a state's parts per principal load in any order, only as written") {
        // Q17 holds two services' parts.
        val q = ctl["sequences"].arr().first { it["label"].s() == "Q17_record_ids_per_principal" }
        val state = ControlStateHandle.fromJson(logL(), canonicalJson(Json.write(q["state"])))
        val parts = controlPartsOf(state)
        eq(parts.map { it.principal }, listOf("service:svc-discord", "service:svc-other"))
        for (part in parts) eq(part.partJson, canonicalJson(Json.write(q["state"]["principals"][part.principal])), part.principal)
        eq(controlStateFromParts(logL(), parts.reversed()).state.toJson(), state.toJson(), "any order")
        eq(controlStateFromParts(logL(), emptyList()).state.toJson(), ControlStateHandle(logL()).toJson(), "none")
        eq(state.part("service:svc-none"), null)
        eq(controlStandingOf(state.standing("member:dev-mac")), mapOf("held" to false, "interrupted" to false))
        throwsCode("stored_invalid") { controlStateFromParts(logL(), listOf(parts[0], parts[0])) }
        throwsCode("malformed") { controlStateFromParts(logL(), listOf(ControlStatePart("service:svc-discord", "{"))) }
        // A key that names no service.
        throwsCode("stored_invalid") { controlStateFromParts(logL(), listOf(ControlStatePart("host:host-a", parts[0].partJson))) }
        throwsCode("stored_invalid") { controlStateFromParts(logL(), listOf(ControlStatePart("member:dev-mac", parts[0].partJson))) }
        throwsCode("stored_invalid") { controlStateFromParts(logL(), listOf(ControlStatePart("svc-discord", parts[0].partJson))) }
        // A part whose device list can't be read might be this list's: it fails.
        throwsCode("stored_invalid") { controlStateFromParts(logL(), listOf(ControlStatePart("service:svc-other", parts[1].partJson.replace(ctl["genesis_hash"].s(), "zz")))) }
        // Each part names its device list: another list's (an earlier pairing's
        // leftovers) is skipped and reported for deletion, this list's loads.
        val otherAccount = ControlStatePart("service:svc-discord", parts[0].partJson.replace("\"acct-test-1\"", "\"acct-other\""))
        val otherGenesis = ControlStatePart("service:svc-other", parts[1].partJson.replace(ctl["genesis_hash"].s(), "11".repeat(32)))
        val mixed = controlStateFromParts(logL(), listOf(otherGenesis, parts[0]))
        eq(mixed.foreign, listOf("service:svc-other"))
        eq(mixed.state.principals(), listOf("service:svc-discord"))
        eq(mixed.state.part("service:svc-discord"), parts[0].partJson)
        val foreign = controlStateFromParts(logL(), listOf(otherAccount, otherGenesis))
        eq(foreign.foreign, listOf("service:svc-discord", "service:svc-other"))
        eq(foreign.state.toJson(), ControlStateHandle(logL()).toJson())
    }
    check("control records: a failed commit loses no effect (apply leaves its handle as it was)") {
        val state = ControlStateHandle(logL())
        val before = state.toJson()
        val record = Json.write(ctlByLabel.getValue("S5_revoke_interrupt")["record"])
        val a = ctl["stations"]["A"]
        val pos = ControlFeedPos(a["origin"].s(), a["feed_id"].s(), 1uL)
        val first = state.apply(record, logL(), pos)
        eq(first.applied.actions.size, 2)
        // The caller's transaction failed: apply again to the handle it kept.
        eq(state.toJson(), before)
        val again = state.apply(record, logL(), pos)
        eq(again.applied, first.applied, "the same results and actions")
        eq(again.next.toJson(), first.next.toJson())
        // Committed: the next state goes on, and the record is a duplicate.
        eq(again.next.apply(record, logL(), pos).applied.result, ControlResultKind.DUPLICATE)
    }
    check("control records: a Station's service key signs with no confirmation, a native manager's asks a fresh one") {
        val station = JdkKeys()
        val svc = keys["svc-discord"]["auth"]
        station.addEd25519("svc-discord/auth", unhex(svc["secret_hex"].s()), unhex(svc["pub_hex"].s()))
        val mac = keys["dev-mac"]["auth"]
        station.addP256("dev-mac/auth", unhex(mac["secret_hex"].s()), unhex(mac["pub_hex"].s()))
        for ((label, keyId, purpose) in listOf(
            Triple("S1_cover", "svc-discord/auth", SigningPurpose.SERVICE_CONTROL),
            Triple("S4_revoke", "svc-discord/auth", SigningPurpose.SERVICE_CONTROL),
            Triple("M1_revoke", "dev-mac/auth", SigningPurpose.CONTROL_RECORD),
            Triple("M2_interrupt", "dev-mac/auth", SigningPurpose.CONTROL_RECORD))) {
            val r = ctlByLabel.getValue(label)
            val made = buildControlRecord(station, keyId, controlBodyOf(r["record"]["body"])!!)
            val sent = station.requests.last()
            eq(sent.purpose, purpose, label)
            eq(sent.freshConfirmation, purpose == SigningPurpose.CONTROL_RECORD, label)
            eq(sent.bodyJson, r["jcs"], label)
            eq(sent.label, "atem-host-work-control-v1", label)
            // The JDK's P-256 signatures are randomized: the record verifies as the vector's.
            val last = r["checks"].arr().last()
            eq(verdictOf(last["chain"], verifyControlRecord(logAfter(strs(last["chain"])), made)), last.obj(), label)
        }
    }

    // ------------------------------- delegated host work: the Station's side
    // r9-control-ack-*: every acknowledgment fixture through AckLedgerHandle
    // as a Station persists it (each call's next state committed before the
    // reports go, adopted after; restarts reload the committed state;
    // replicas serialized); a call never changes its handle; the relay
    // builders and readers agree; the Portal's statuses in their classes.
    fun canon(v: Any?) = canonicalJson(Json.write(v))
    fun intentOf(i: ReportIntentInfo): Map<String, Any?> = mapOf(
        "not_before" to i.notBefore,
        "report" to when (val r = i.report) {
            is StationReport.RevocationApplied -> mapOf("kind" to "revocation_applied", "integration_id" to r.integrationId,
                "host" to r.host, "record_id" to r.recordId)
            is StationReport.Revoked -> mapOf("kind" to "revoked", "integration_id" to r.integrationId,
                "outcome" to r.outcome, "pending_hosts" to r.pendingHosts)
        },
        "report_id" to i.reportId)
    fun alertOf(a: LedgerAlertInfo): Map<String, Any?> = when (a) {
        is LedgerAlertInfo.ReportRefused -> mapOf("kind" to "report_refused", "report_id" to a.reportId)
        is LedgerAlertInfo.ReportingStopped -> mapOf("kind" to "reporting_stopped", "client_id" to a.clientId)
        is LedgerAlertInfo.ReportsDropped -> mapOf("kind" to "reports_dropped", "client_id" to a.clientId, "dropped" to a.dropped)
    }
    fun answerOf(a: ReportAnswerKind) = when (a) {
        ReportAnswerKind.CONFIRM -> "confirm"
        ReportAnswerKind.RETRY -> "retry"
        ReportAnswerKind.REFUSE -> "refuse"
        ReportAnswerKind.STOP_REPORTING -> "stop_reporting"
    }
    fun linkOf(l: Any?) = LinkAssociationInfo(l["account_id"].s(), l["genesis_hash"].s(), l["host_id"].s(),
        l["host_trust_gen"].l().toULong(), l["connection_id"].s())
    fun ctlRecord(label: String) = Json.write(ctlByLabel.getValue(label)["record"])
    val ackNames = dir.list()!!.filter { it.startsWith("r9-control-ack-") && it.endsWith(".json") }
        .map { it.removeSuffix(".json") }.sorted()
    for (name in ackNames) check("Station acks: $name through AckLedgerHandle") {
        eq(ackNames.size, 8, "the acknowledgment fixtures")
        val f = load(name)
        val setup = f["setup"]
        val st = setup["station"]
        var ledger = AckLedgerHandle(st["origin"].s(), st["account_id"].s(), st["genesis_hash"].s())
        var committed = ledger.toJson()
        var now = setup["station_now_ms"].l().toULong()
        var clientId = setup.obj()["report_client_id"] as String?
        fun input(on: AckLedgerHandle, step: Any?): AckTransition? {
            val o = step.obj()
            return when {
                // No revoked_at_ms: no authenticated original time.
                "control_record" in o -> on.record(ctlRecord(o["control_record"].s()),
                    o["revoked_at_ms"]?.l()?.toULong(), strs(o["covered_hosts"]), now)
                "learn_revoked_at" in o -> {
                    val at = o["revoked_at_ms"].l().toULong()
                    if ("refused" in o) {
                        throwsCode(o["refused"].s()) { on.learnRevokedAt(o["learn_revoked_at"].s(), at, now) }
                        null
                    } else on.learnRevokedAt(o["learn_revoked_at"].s(), at, now)
                }
                "control_ack" in o -> {
                    val link = linkOf(setup["links"][o["link"].s()])
                    val ack = Json.write(o["control_ack"])
                    if ("refused" in o) {
                        throwsCode(o["refused"].s()) { on.ack(link, ack, now) }
                        null
                    } else on.ack(link, ack, now)
                }
                "tick" in o -> on.tick(now)
                else -> throw AssertionError("not an input: ${Json.write(step)}")
            }
        }
        fun made(t: AckTransition, step: Any?) {
            eq(t.made.map { it.reportId }, strs(step["made"]), "$name made")
            eq(t.alerts, emptyList<LedgerAlertInfo>(), "$name alerts")
        }
        fun commit(t: AckTransition) {
            committed = t.next.toJson()
            ledger = t.next
        }
        fun sendable(id: String) {
            if (ledger.pendingReports().none { it.reportId == id }) throw AssertionError("$id is not sendable")
        }
        // A branch is another history from the committed state, kept apart:
        // its steps between a save and a restore of the Station.
        fun flat(steps: List<Any?>): List<Any?> = steps.flatMap { s ->
            val inner = s.obj()["branch"]
            if (inner == null) listOf(s)
            else listOf(mapOf("branch_start" to true)) + flat(inner.arr()) + listOf(mapOf("branch_end" to true))
        }
        val saved = ArrayList<List<Any?>>()
        for (step in flat(f["steps"].arr())) {
            val o = step.obj()
            when {
                "control_record" in o || "control_ack" in o || "learn_revoked_at" in o || "tick" in o -> {
                    val t = input(ledger, step)
                    if (t != null) {
                        made(t, step)
                        if (o["commit"] != false) commit(t)
                    }
                }
                "replica" in o -> {
                    val inner = o["replica"]
                    val t1 = input(AckLedgerHandle.fromJson(committed), inner)!!
                    val t2 = input(AckLedgerHandle.fromJson(committed), inner)!!
                    eq(t1.next.toJson(), t2.next.toJson(), "$name replicas' states")
                    eq(t1.made, t2.made, "$name replicas' intents")
                    made(t1, inner)
                    commit(t1)
                    eq(input(AckLedgerHandle.fromJson(committed), inner)!!.made, emptyList<ReportIntentInfo>(), "$name the replica that lost")
                }
                "either_order" in o -> {
                    // Two Stations take the two inputs in either order: the
                    // same next state and the same reports; the first commits.
                    fun both(x: Any?, y: Any?): Pair<AckLedgerHandle, List<String>> {
                        val t1 = input(AckLedgerHandle.fromJson(committed), x)!!
                        val t2 = input(t1.next, y)!!
                        return t2.next to (t1.made + t2.made).map { it.reportId }
                    }
                    val (x, y) = o["either_order"].arr()
                    val (n1, m1) = both(x, y)
                    val (n2, m2) = both(y, x)
                    eq(n1.toJson(), n2.toJson(), "$name either order's states")
                    eq(m1, m2, "$name either order's reports")
                    eq(m1, strs(o["made"]), "$name made")
                    committed = n1.toJson()
                    ledger = n1
                }
                "branch_start" in o -> {
                    saved.add(listOf(ledger, committed, now, clientId))
                    ledger = AckLedgerHandle.fromJson(committed)
                }
                "branch_end" in o -> {
                    val back = saved.removeAt(saved.size - 1)
                    ledger = back[0] as AckLedgerHandle
                    committed = back[1] as String
                    now = back[2] as ULong
                    clientId = back[3] as String?
                }
                // Each revocation's start, as the state keeps it.
                "expect_start" in o -> eq(canon(Json.parse(ledger.toJson())["revocations"].obj().mapValues { it.value["revoked_at_ms"] }),
                    canon(o["expect_start"]), "$name starts")
                "advance_ms" in o -> now += o["advance_ms"].l().toULong()
                "restart" in o -> {
                    ledger = AckLedgerHandle.fromJson(committed)
                    eq(ledger.toJson(), committed, "$name restart")
                }
                "expect_report" in o -> eq(canon(ledger.pendingReports().map(::intentOf)), canon(o["expect_report"]), "$name reports")
                "confirm" in o -> {
                    sendable(o["confirm"].s())
                    commit(ledger.confirm(o["confirm"].s()))
                }
                "report_failure" in o -> {
                    val fl = o["report_failure"]
                    val id = fl["report_id"].s()
                    sendable(id)
                    val status = fl["status"]
                    val answer = if (status is Long) answerOf(reportAnswer(status.toInt().toUShort())) else "retry"
                    eq(answer, fl["answer"], "$name answer")
                    val t = when (answer) {
                        "refuse" -> ledger.refuse(id)
                        "stop_reporting" -> ledger.stopReporting(clientId!!)
                        else -> null
                    }
                    eq(canon(t?.alerts?.map(::alertOf) ?: emptyList<Any?>()), canon(fl.obj()["alerts"] ?: emptyList<Any?>()), "$name alerts")
                    if (t != null) commit(t)
                }
                "expect_resign_alerts" in o -> eq(ledger.resignAlerts(),
                    strs(o["expect_resign_alerts"]).map { ctlByLabel.getValue(it)["record"]["body"]["record_id"].s() }.sorted(), "$name resign alerts")
                // The ledger's counts, as its state writes them (`done`).
                "expect_counts" in o -> eq(canon(Json.parse(ledger.toJson())["done"]), canon(o["expect_counts"]), "$name counts")
                "expect_refused" in o -> eq(ledger.refusedReports(), strs(o["expect_refused"]), "$name refused")
                "expect_dropped" in o -> eq(ledger.droppedReports(), strs(o["expect_dropped"]), "$name dropped")
                "resume_reporting" in o -> {
                    clientId = o["resume_reporting"].s()
                    val t = ledger.resumeReporting(clientId!!)
                    eq(canon(t.alerts.map(::alertOf)), canon(o["alerts"]), "$name resume alerts")
                    eq(t.made, emptyList<ReportIntentInfo>(), "$name resume")
                    commit(t)
                }
                "expect_stopped" in o -> {
                    eq(ledger.stoppedClientId() ?: false, o["expect_stopped"], "$name stopped")
                    eq(ledger.reportingStopped(), o["expect_stopped"] != false, "$name stopped")
                }
                "expect_portal" in o -> {} // the Portal's side: no Portal model here
                else -> throw AssertionError("unknown step ${Json.write(step)}")
            }
        }
    }
    // The snapshot checker (Astation #114, items 2 and 6): every case of the
    // control vectors' `snapshots` through checkControlSnapshotConsistency,
    // and its input refused outside its grammar.
    fun snapshotOut(a: ControlSnapshotConsistency): Map<String, Any?> = when (a) {
        is ControlSnapshotConsistency.Consistent -> mapOf("consistent" to true)
        is ControlSnapshotConsistency.Inconsistent -> linkedMapOf<String, Any?>("consistent" to false,
            "index" to a.index.toLong(), "code" to a.code, "principal" to a.principal).also { v ->
            a.recordId?.let { v["record_id"] = it }
            a.reason?.let { v["reason"] = it }
            a.effect?.let { v["effect"] = it }
        }
    }
    fun snapshotRun(c: Any?, origin: String = c["origin"].s(), candidate: String = c["candidate_feed_id"].s(),
                    snapshot: List<String> = strs(c["snapshot"]).map { ctlRecord(it) },
                    marks: List<ControlSnapshotMark> = c["marks"].obj().map { (p, m) -> ControlSnapshotMark(p, m.l().toULong()) },
                    covered: List<String> = strs(c["covered"]), provisioned: List<String> = strs(c["provisioned"])) =
        checkControlSnapshotConsistency(logAfter(strs(c["chain"])), origin, candidate,
            strs(c["retained"]).map { ctlRecord(it) }, snapshot, marks, covered, provisioned)
    check("control snapshots: every case through checkControlSnapshotConsistency") {
        val cases = ctl["snapshots"].arr()
        eq(cases.size >= 8, true, "snapshot cases")
        for (c in cases) eq(canon(snapshotOut(snapshotRun(c))), canon(c["expect"]), c["label"].s())
        eq(cases.any { it["expect"].obj()["code"] == "coverage_dropped" }, true, "a coverage_dropped case")
        val n1 = cases.first { it["label"] == "N1_retained_native_revoke" }
        val mark = ControlSnapshotMark("service:svc-discord", n1["marks"]["service:svc-discord"].l().toULong())
        throwsCode("unknown_field") { snapshotRun(n1, snapshot = listOf(ctlRecord("A2_cover"), ctlRecord("P4_unknown_field"))) }
        throwsCode("malformed") { snapshotRun(n1, origin = n1["origin"].s() + "/") }
        throwsCode("malformed") { snapshotRun(n1, candidate = n1["candidate_feed_id"].s().uppercase()) }
        throwsCode("malformed") { snapshotRun(n1, marks = listOf(mark, mark)) }
        throwsCode("malformed") { snapshotRun(n1, marks = listOf(ControlSnapshotMark("member:dev-mac", 1uL))) }
        throwsCode("malformed") { snapshotRun(n1, covered = listOf("service:svc-discord", "service:svc-discord")) }
        throwsCode("malformed") { snapshotRun(n1, provisioned = listOf("host:host-a")) }
        throwsCode("malformed") { snapshotRun(n1, provisioned = listOf("service:svc-discord", "service:svc-discord")) }
    }
    // A current manager's re-signed copy of a former manager's stop
    // (r9-vectors-resigned-copy; host-work-v1 §11.1, condition (c)): each
    // case through checkResignedCopy (the copy, or Invalid with the copy
    // check's code and detail), and the snapshots the effect-only checker
    // passes whose stop the copy check refuses.
    val rcopy = load("r9-vectors-resigned-copy")
    fun rcopyLog(c: Any?): MembershipLog {
        val at = HostClock(c["now_ms"].l().toULong(), 1000uL, "boot-1")
        val chain = c["chain"].arr().map { label -> Json.write(rcopy["entries"].arr().first { it["label"] == label }["entry"]) }
        val log = MembershipLog.verify(account, genesis, l + chain, at)
        c.obj()["freeze"]?.let { log.extend(listOf(entry(it.s())), at) }
        return log
    }
    fun rcopyRecord(label: Any?) = Json.write(rcopy["records"].arr().first { it["label"] == label }["record"])
    fun copyRefusal(f: () -> Unit): Map<String, Any?> {
        try {
            f()
        } catch (e: AtemException.Invalid) {
            return linkedMapOf<String, Any?>("code" to e.code).also { if (e.detail.isNotEmpty()) it["detail"] = e.detail }
        }
        throw AssertionError("expected a refusal, nothing thrown")
    }
    check("resigned copy: every record verifies on its chains as `checks` says") {
        var verdicts = 0
        val at = mapOf("now_ms" to rcopy["cases"][0]["now_ms"])
        for (r in rcopy["records"].arr()) {
            val label = r["label"].s()
            val json = Json.write(r["record"])
            val parseError = r.obj()["parse_error"]
            if (parseError != null) {
                throwsCode(parseError.s()) { verifyControlRecord(logL(), json) }
                continue
            }
            for (c in r["checks"].arr()) {
                // The file's verdicts name the signer only (no key_seq).
                val got = verdictOf(c["chain"], verifyControlRecord(rcopyLog(at + ("chain" to c["chain"])), json)) - "key_seq"
                eq(got, c.obj(), "$label on ${c["chain"]}")
                verdicts++
            }
        }
        check(verdicts >= 84) { "$verdicts verdicts" }
    }
    check("resigned copy: every case through checkResignedCopy") {
        eq(resignedCopyCodes(), strs(rcopy["codes"]), "codes")
        val codes = sortedSetOf<String>()
        for (c in rcopy["cases"].arr()) {
            val judge = { checkResignedCopy(rcopyLog(c), c["original_json"].s(), c["copy_json"].s(), c["candidate_feed_id"].s()) }
            val expect = c.obj()["expect"]
            if (expect == null) {
                val got = copyRefusal { judge() }
                val want = linkedMapOf<String, Any?>("code" to c["code"]).also { w -> c.obj()["detail"]?.let { w["detail"] = it } }
                eq(canon(got), canon(want), c["label"].s())
                codes.add(got.getValue("code") as String)
                continue
            }
            val v = judge()
            val out = linkedMapOf<String, Any?>("original_record_id" to v.originalRecordId, "copy_record_id" to v.copyRecordId,
                "signer" to v.signer, "principal" to v.principal, "action" to v.action, "feed" to v.feed)
            eq(canon(out), canon(expect), c["label"].s())
        }
        eq(codes.toList(), strs(rcopy["codes"]).sorted(), "every code")
    }
    check("resigned copy: the snapshot checker passes what the copy check refuses") {
        for (p in rcopy["checker_passes"].arr()) {
            val snap = p["snapshot"]
            val marks = snap["marks"].obj().map { (k, m) -> ControlSnapshotMark(k, m.l().toULong()) }
            val a = checkControlSnapshotConsistency(rcopyLog(p), snap["origin"].s(), snap["candidate_feed_id"].s(),
                snap["retained"].arr().map { rcopyRecord(it) }, snap["snapshot"].arr().map { rcopyRecord(it) }, marks, strs(snap["covered"]),
                strs(snap["provisioned"]))
            eq(canon(snapshotOut(a)), canon(snap["expect"]), "${p["label"].s()}: consistent")
            val got = copyRefusal { checkResignedCopy(rcopyLog(p), rcopyRecord(p["original"]), rcopyRecord(p["copy"]), p["candidate_feed_id"].s()) }
            eq(canon(got), canon(mapOf("code" to p["code"], "detail" to p["detail"])), "${p["label"].s()}: refused as a copy")
        }
    }
    check("Station acks: a call never changes its handle; the state loads only as written") {
        val f = load("r9-control-ack-per-effect")
        val st = f["setup"]["station"]
        val linkB = linkOf(f["setup"]["links"]["host-b"])
        val nowMs = 1793620940000uL
        val l = AckLedgerHandle(st["origin"].s(), st["account_id"].s(), st["genesis_hash"].s())
            .record(ctlRecord("S4_revoke"), 1793620903000uL, listOf("host-b", "host-c"), nowMs).next
        val before = l.toJson()
        val ack = Json.write(f["steps"][6]["control_ack"])
        val t1 = l.ack(linkB, ack, nowMs)
        val t2 = l.ack(linkB, ack, nowMs)
        // The commit failed: the handle is as it was, and the same call again gives the same.
        eq(l.toJson(), before)
        eq(t1.next.toJson(), t2.next.toJson())
        eq(t1.made, t2.made)
        eq(t1.made.size, 1)
        val id = t1.made[0].reportId
        eq(t1.next.refuse(id).alerts, listOf(LedgerAlertInfo.ReportRefused(id)))
        eq(t1.next.pendingReports().size, 1)
        val stopped = t1.next.stopReporting("station-1").next
        eq(stopped.reportingStopped(), true)
        eq(stopped.stoppedClientId(), "station-1")
        eq(stopped.pendingReports(), emptyList<ReportIntentInfo>())
        eq(t1.next.reportingStopped(), false)
        // The same report client ID keeps every report; another drops them.
        eq(stopped.resumeReporting("station-1").next.pendingReports(), t1.next.pendingReports())
        val other = stopped.resumeReporting("station-2")
        eq(other.alerts, listOf(LedgerAlertInfo.ReportsDropped("station-1", listOf(id))))
        eq(other.next.droppedReports(), listOf(id))
        eq(other.next.droppedClientIds(), listOf("station-1"))
        throwsCode("malformed") { l.stopReporting("a b") }
        val text = t1.next.toJson()
        eq(AckLedgerHandle.fromJson(text).toJson(), text)
        throwsCode("malformed") { AckLedgerHandle.fromJson("[") }
        throwsCode("unsupported_version") { AckLedgerHandle.fromJson(text.replace("\"v\":1", "\"v\":2")) }
        throwsCode("stored_invalid") { AckLedgerHandle.fromJson(text.replaceFirst("{", "{\"extra\":1,")) }
        throwsCode("malformed") { AckLedgerHandle("https://Station-dev.agora.build/", st["account_id"].s(), st["genesis_hash"].s()) }
        throwsCode("incomplete_link") { l.ack(linkB.copy(connectionId = ""), ack, nowMs) }
        throwsCode("not_the_link") { l.ack(linkB, ack.replace("host-b", "host-c"), nowMs) }
        throwsCode("unknown_field") { l.record(ctlRecord("P4_unknown_field"), 0uL, emptyList(), nowMs) }
        throwsCode("malformed") { l.learnRevokedAt("service:svc-discord", 9007199254740992uL, nowMs) }
        throwsCode("unknown_revocation") { l.learnRevokedAt("service:svc-other", 0uL, nowMs) }
    }
    check("Station calls: fixture acks read and write back; pages, heads and fetches round-trip; builders refuse what readers refuse") {
        for (name in ackNames) for (step in load(name)["steps"].arr()) {
            val inner = step.obj()["replica"] ?: step
            val msg = inner.obj()["control_ack"] ?: continue
            val read = relayDecodeToStation(Json.write(msg)) as RelayToStation.ControlAck
            eq(canonicalJson(relayControlAck(read.ack)), canon(msg), name)
        }
        val a = ctl["stations"]["A"]
        val origin = a["origin"].s()
        val feed = a["feed_id"].s()
        // Correlation: the call's id is the caller's, a lowercase UUID v4.
        val request = "5d0e9a3c-2b1f-4c8d-9e7a-6b5c4d3e2f10"
        eq(relayDecodeToStation(relayControlSync(request, origin, feed, 7uL)), RelayToStation.ControlSync(request, origin, feed, 7uL))
        eq(relayDecodeToStation(relayControlSync(request, origin, null, 0uL)), RelayToStation.ControlSync(request, origin, null, 0uL))
        throwsCode("malformed") { relayControlSync(request, origin, null, 5uL) }
        throwsCode("malformed") { relayControlSync(request.uppercase(), origin, feed, 7uL) }
        val page = listOf("S1_cover", "S4_revoke", "M1_revoke").mapIndexed { i, label -> RelayFeedRecord((i + 1).toULong(), ctlRecord(label)) }
        fun result(after: ULong, head: ULong, records: List<RelayFeedRecord>) =
            relayControlSyncResult(request, origin, feed, after, head, 1793620940000uL, records)
        val built = result(0uL, 3uL, page)
        val read = relayDecodeToHost(built) as RelayToHost.ControlSyncResult
        eq(listOf(read.requestId, read.after), listOf<Any>(request, 0uL))
        eq(read.records.map { canonicalJson(it.recordJson) }, page.map { canonicalJson(it.recordJson) })
        eq(relayControlSyncAnswers(relayControlSync(request, origin, feed, 0uL), built), RelaySyncVerdict.ANSWERS)
        eq(relayControlSyncAnswers(relayControlSync(request, origin, feed, 1uL), built), RelaySyncVerdict.AFTER)
        val refusedPage = page.mapIndexed { i, r -> if (i == 1) RelayFeedRecord(r.feedSeq, ctlRecord("P4_unknown_field")) else r }
        throwsCode("unknown_field") { result(0uL, 3uL, refusedPage) }
        throwsCode("malformed") { result(0uL, 2uL, page) }
        throwsCode("malformed") { result(0uL, 3uL, listOf(page[1], page[0])) }
        // Strictly after the echoed after; a head below after holds no record.
        throwsCode("malformed") { result(1uL, 3uL, page) }
        eq((relayDecodeToHost(result(9uL, 3uL, emptyList())) as RelayToHost.ControlSyncResult).records.size, 0)
        throwsCode("malformed") { result(9uL, 3uL, listOf(page[2])) }
        val heads = listOf(RelayFeedHead(origin, feed, 3uL, 1793620940000uL))
        val hm = relayHeads(heads, mlogHead)
        eq(relayDecodeToHost(hm), RelayToHost.Heads(heads, mlogHead))
        val withMailbox = Json.parse(hm).obj() + ("mailbox" to mapOf("mailbox_id" to feed, "head" to 1L))
        throwsCode("unknown_field") { relayDecodeToHost(Json.write(withMailbox)) }
        eq(relayDecodeToStation(relayMembershipFetch(2uL)), RelayToStation.MembershipFetch(2uL))
        val entries = listOf("E3", "E4", "E5", "E6").map(::entry)
        val fetched = relayDecodeToHost(relayMembershipFetchResult(mlogHead, entries)) as RelayToHost.MembershipFetchResult
        eq(fetched.head, mlogHead)
        eq(fetched.entries.map(::canonicalJson), entries.map(::canonicalJson))
        throwsCode("wrong_message") { relayDecodeToHost(relayControlSync(request, origin, null, 0uL)) }
        throwsCode("wrong_message") { relayDecodeToStation("{\"type\":\"relay\",\"op\":\"push_hint\",\"hints\":[]}") }
        throwsCode("not_strict") { relayDecodeToStation("{") }
    }
    // designs/protocol/fixtures/r9-vectors-host-route.json's `removed`
    // section (designs/groups.md §10): a route proof checked as a removed
    // host's.
    check("host route: a removed host's proof names its host, the trust generation of its key and the entry that removed it (groups.md §10)") {
        val route = load("r9-vectors-host-route")
        val own = route["entries"].arr().associate { it["label"].s() to Json.write(it["entry"]) }
        fun logOf(chain: Any?) = MembershipLog.verify(account, genesis, l + chain.arr().map { own.getValue(it.s()) }, now)
        val challenge = route["challenge"]
        val nonce = unhex(challenge["nonce_hex"].s())
        val room = challenge["room"].s()
        val atemId = challenge["atem_id"].s()
        fun run(c: Any?) = verifyRemovedHostRoute(logOf(c["chain"]), Json.write(c["message"]["proof"]), nonce, room, atemId)
        val valid = route["removed"]["valid"].arr()
        eq(valid.size, 4, "valid cases")
        for (c in valid) {
            val e = c["expect"]
            eq(run(c), RemovedHostRoute(e["host_id"].s(), e["host_trust_gen"].l().toULong(), e["removed_at_seq"].l().toULong()), c["label"].s())
        }
        val invalid = route["removed"]["invalid"].arr()
        eq(invalid.size, 16, "invalid cases")
        for (c in invalid) {
            try {
                run(c)
                throw AssertionError("${c["label"].s()}: nothing thrown")
            } catch (e: AtemException.Invalid) {
                eq(e.code, c["code"].s(), c["label"].s())
            }
        }
        throwsCode("malformed") {
            verifyRemovedHostRoute(logOf(valid[0]["chain"]), Json.write(valid[0]["message"]["proof"]), nonce.copyOf(31), room, atemId)
        }
    }
    check("Station calls: the three refusals exactly and read strictly; a stale-association ack refused without disclosure or ledger advance") {
        val refusals: List<Triple<(RelayRefusalCode) -> String, String, RelayToHost>> = listOf(
            Triple({ c -> relayControlSyncRefused(c) }, "control_sync_refused", RelayToHost.ControlSyncRefused(RelayRefusalCode.FORBIDDEN)),
            Triple({ c -> relayMembershipFetchRefused(c) }, "membership_fetch_refused", RelayToHost.MembershipFetchRefused(RelayRefusalCode.FORBIDDEN)),
            Triple({ c -> relayControlAckRefused(c) }, "control_ack_refused", RelayToHost.ControlAckRefused(RelayRefusalCode.FORBIDDEN)))
        for ((build, op, want) in refusals) {
            val msg = build(RelayRefusalCode.FORBIDDEN)
            eq(canonicalJson(msg), canon(mapOf("type" to "relay", "op" to op, "code" to "forbidden")), op)
            eq(relayDecodeToHost(msg), want, op)
            throwsCode("wrong_message") { relayDecodeToStation(msg) }
            for ((fields, code) in listOf("\"code\":\"not_found\"" to "malformed", "\"code\":null" to "malformed",
                "\"code\":\"forbidden\",\"feed_id\":\"x\"" to "unknown_field",
                "\"code\":\"forbidden\",\"code\":\"forbidden\"" to "not_strict")) {
                throwsCode(code) { relayDecodeToHost("{\"type\":\"relay\",\"op\":\"$op\",$fields}") }
            }
        }
        // A stale association: the link was verified at trust generation 2, the ack claims 1.
        val f = load("r9-control-ack-deadline")
        val st = f["setup"]["station"]
        val nowMs = 1793620940000uL
        val l = AckLedgerHandle(st["origin"].s(), st["account_id"].s(), st["genesis_hash"].s())
            .record(ctlRecord("S4_revoke"), 1793620903000uL, listOf("host-b"), nowMs).next
        val before = l.toJson()
        val ack = Json.write(f["steps"][1]["control_ack"])
        val link = linkOf(f["setup"]["links"]["host-b"]).copy(hostTrustGen = 2uL)
        throwsCode("not_the_link") { l.ack(link, ack, nowMs) }
        eq(l.toJson(), before)
        eq(l.pendingReports(), emptyList<ReportIntentInfo>())
        val reply = relayControlAckRefused(RelayRefusalCode.FORBIDDEN)
        for (secret in listOf(st["account_id"].s(), st["genesis_hash"].s(), st["origin"].s(), "host-b",
            ctlByLabel.getValue("S4_revoke")["record"]["body"]["record_id"].s())) {
            if (reply.contains(secret)) throw AssertionError("the refusal names $secret")
        }
        eq(l.ack(link.copy(hostTrustGen = 1uL), ack, nowMs).made.size, 2)
    }
    // r9-vectors-station-calls (host-work-v1 §11.4): every message of the six
    // Station calls and the three refusals as the builders write it, byte for
    // byte from its fields (an ack is written again from what it decoded to),
    // read back to those fields (each page record judged by
    // parseControlRecord as the file says), refused by the other side's
    // reader, and every invalid text refused with its code. A page record the
    // control parser refuses can't be built: a Station serves only what it
    // validated at intake.
    val stationCalls = load("r9-vectors-station-calls")
    check("Station calls: the byte goldens build exactly, read back to their fields and are refused by the other side; every invalid variant is refused with its code") {
        fun head(h: Any?) = LogHead(h["seq"].l().toULong(), h["hash"].s())
        fun feedHead(f: Any?) = RelayFeedHead(f["origin"].s(), f["feed_id"].s(), f["head"].l().toULong(), f["station_time"].l().toULong())
        fun judge(recordJson: String): Map<String, Any?> = try {
            mapOf("parses" to true, "record_id" to parseControlRecord(recordJson).recordId)
        } catch (e: AtemException) {
            mapOf("parses" to false, "error" to e.codeOf())
        }
        eq(stationCalls["max_message_bytes"].l(), 262144L)
        eq(stationCalls["calls"].arr().size >= 20, true, "goldens")
        // The shared vocabulary of reasons (O5), exported: a reason outside
        // it is a later version's, unrecognized.
        val vocabulary = controlWhyCodes()
        eq(vocabulary, stationCalls["why_codes"].arr().map { it.s() }, "the vocabulary of reasons")
        fun reasonsOf(name: String): List<String> =
            stationCalls["calls"].arr().first { it["name"].s() == name }["fields"]["results"].arr()
                .flatMap { it["effects"].arr() }.mapNotNull { it.obj()["why"] as String? }
        eq(reasonsOf("control_ack_with_reasons").all { it in vocabulary }, true, "known reasons")
        eq(reasonsOf("control_ack_with_unrecognized_reasons").count { it !in vocabulary }, 2, "unrecognized reasons")
        for (c in stationCalls["calls"].arr()) {
            val f = c["fields"]
            val wire = c["wire"].s()
            val name = c["name"].s()
            when (val op = c["op"].s()) {
                "control_sync" -> {
                    val feed = f.obj()["feed_id"] as String?
                    val after = f["after"].l().toULong()
                    eq(relayControlSync(f["request_id"].s(), f["origin"].s(), feed, after), wire, name)
                    throwsCode("wrong_message") { relayDecodeToHost(wire) }
                    eq(relayDecodeToStation(wire), RelayToStation.ControlSync(f["request_id"].s(), f["origin"].s(), feed, after), name)
                }
                "control_sync_result" -> {
                    val items = f["records"].arr()
                    val records = items.map { RelayFeedRecord(it["feed_seq"].l().toULong(), Json.write(it["record"])) }
                    val judged = c["judged"].arr()
                    val refused = judged.firstOrNull { it["parses"] == false }
                    eq(refused != null, c.obj()["hand_assembled"] == true, "$name hand_assembled")
                    val build = {
                        relayControlSyncResult(f["request_id"].s(), f["origin"].s(), f["feed_id"].s(), f["after"].l().toULong(),
                            f["head"].l().toULong(), f["station_time"].l().toULong(), records)
                    }
                    if (refused == null) eq(build(), wire, name) else throwsCode(refused["error"].s()) { build() }
                    throwsCode("wrong_message") { relayDecodeToStation(wire) }
                    val read = relayDecodeToHost(wire) as RelayToHost.ControlSyncResult
                    eq(listOf(read.requestId, read.origin, read.feedId, read.after, read.head, read.stationTime),
                        listOf(f["request_id"].s(), f["origin"].s(), f["feed_id"].s(), f["after"].l().toULong(),
                            f["head"].l().toULong(), f["station_time"].l().toULong()), name)
                    eq(read.records.size, items.size, "$name records")
                    read.records.forEachIndexed { i, r ->
                        eq(r.feedSeq, items[i]["feed_seq"].l().toULong(), "$name feed_seq")
                        eq(Json.parse(r.recordJson), items[i]["record"], "$name record $i")
                        eq(judge(r.recordJson), judged[i].obj().filterKeys { it != "feed_seq" }, "$name record $i judged")
                    }
                }
                "heads" -> {
                    val feeds = f["feeds"].arr().map(::feedHead)
                    eq(relayHeads(feeds, head(f["membership"])), wire, name)
                    throwsCode("wrong_message") { relayDecodeToStation(wire) }
                    eq(relayDecodeToHost(wire), RelayToHost.Heads(feeds, head(f["membership"])), name)
                }
                "control_ack" -> {
                    throwsCode("wrong_message") { relayDecodeToHost(wire) }
                    val read = relayDecodeToStation(wire) as RelayToStation.ControlAck
                    eq(relayControlAck(read.ack), wire, "$name written again")
                    // What it decoded to, field by field, against the golden's fields
                    // (a mapping wrong both ways round wouldn't show in the re-encoding).
                    fun effectsOf(e: List<ControlEffectResult>) = e.map(::controlEffectOf)
                    val ack = read.ack
                    val decoded = mapOf(
                        "account_id" to ack.accountId, "cursor" to ack.cursor.toLong(), "feed_id" to ack.feedId,
                        "genesis_hash" to ack.genesisHash, "host_id" to ack.hostId,
                        "host_trust_gen" to ack.hostTrustGen.toLong(), "origin" to ack.origin,
                        "results" to ack.results.map { r -> mapOf("effects" to effectsOf(r.effects), "record_id" to r.recordId) })
                    eq(decoded, f.obj(), "$name decoded")
                }
                "membership_fetch" -> {
                    val after = f["after"].l().toULong()
                    eq(relayMembershipFetch(after), wire, name)
                    throwsCode("wrong_message") { relayDecodeToHost(wire) }
                    eq(relayDecodeToStation(wire), RelayToStation.MembershipFetch(after), name)
                }
                "membership_fetch_result" -> {
                    val entries = f["entries"].arr().map { Json.write(it) }
                    eq(relayMembershipFetchResult(head(f["head"]), entries), wire, name)
                    throwsCode("wrong_message") { relayDecodeToStation(wire) }
                    val read = relayDecodeToHost(wire) as RelayToHost.MembershipFetchResult
                    eq(read.head, head(f["head"]), name)
                    eq(read.entries.map { Json.parse(it) }, f["entries"].arr(), "$name entries")
                }
                else -> {
                    val built = when (op) {
                        "control_sync_refused" -> relayControlSyncRefused(RelayRefusalCode.FORBIDDEN)
                        "membership_fetch_refused" -> relayMembershipFetchRefused(RelayRefusalCode.FORBIDDEN)
                        else -> relayControlAckRefused(RelayRefusalCode.FORBIDDEN)
                    }
                    val want = when (op) {
                        "control_sync_refused" -> RelayToHost.ControlSyncRefused(RelayRefusalCode.FORBIDDEN)
                        "membership_fetch_refused" -> RelayToHost.MembershipFetchRefused(RelayRefusalCode.FORBIDDEN)
                        else -> RelayToHost.ControlAckRefused(RelayRefusalCode.FORBIDDEN)
                    }
                    eq(built, wire, name)
                    throwsCode("wrong_message") { relayDecodeToStation(wire) }
                    eq(relayDecodeToHost(wire), want, name)
                }
            }
        }
        fun textOf(c: Any?): String {
            val fill = c.obj()["wire_fill"]
            return if (fill == null) c["wire"].s()
                else fill["prefix"].s() + fill["fill"].s().repeat(fill["count"].l().toInt()) + fill["suffix"].s()
        }
        // Exactly the bound is read, the same bound for every call that can carry
        // a large page; `accepts` is what it gives back.
        for (c in stationCalls["at_the_bound"].arr()) {
            val wire = textOf(c)
            val accepts = c["accepts"]
            eq(wire.toByteArray(Charsets.UTF_8).size, 262144, "${c["name"]} bytes")
            when (val read = relayDecodeToHost(wire)) {
                is RelayToHost.ControlSyncResult -> {
                    eq(read.head, accepts["head"].l().toULong(), "${c["name"]} head")
                    eq(read.records.size, accepts["records"].l().toInt(), "${c["name"]} records")
                    eq(read.records.map { judge(it.recordJson)["parses"] }, accepts["records_parse"].arr(), "${c["name"]} parse")
                }
                is RelayToHost.MembershipFetchResult -> {
                    eq(read.head, head(accepts["head"]), "${c["name"]} head")
                    eq(read.entries.size, accepts["entries"].l().toInt(), "${c["name"]} entries")
                }
                else -> throw AssertionError("${c["name"]}: not a page or a fetch result")
            }
            throwsCode("wrong_message") { relayDecodeToStation(wire) }
        }
        for (bad in stationCalls["invalid"].arr()) {
            val wire = textOf(bad)
            if (bad["reader"].s() == "to_host") throwsCode(bad["code"].s()) { relayDecodeToHost(wire) }
            else throwsCode(bad["code"].s()) { relayDecodeToStation(wire) }
        }
    }
    check("Station calls: correlation, each matching case's verdict through relayControlSyncAnswers") {
        fun verdict(v: RelaySyncVerdict) = when (v) {
            RelaySyncVerdict.ANSWERS -> "answers"
            RelaySyncVerdict.REQUEST_ID -> "request_id"
            RelaySyncVerdict.ORIGIN -> "origin"
            RelaySyncVerdict.FEED_ID -> "feed_id"
            RelaySyncVerdict.AFTER -> "after"
        }
        val cases = stationCalls["matching"].arr()
        eq(cases.size >= 9, true, "matching cases")
        val seen = mutableSetOf<String>()
        for (c in cases) {
            val calls = c["calls"].arr()
            val verdicts = c["verdicts"].arr()
            eq(calls.size, verdicts.size, "${c["name"]} verdicts")
            calls.forEachIndexed { i, call ->
                val got = verdict(relayControlSyncAnswers(call.s(), c["result"].s()))
                eq(got, verdicts[i].s(), "${c["name"]} call $i")
                seen.add(got)
            }
        }
        eq(seen.sorted(), listOf("after", "answers", "feed_id", "origin", "request_id"), "every verdict")
        val first = cases[0]
        throwsCode("wrong_message") { relayControlSyncAnswers(first["result"].s(), first["result"].s()) }
        throwsCode("wrong_message") { relayControlSyncAnswers(first["calls"][0].s(), first["calls"][0].s()) }
        throwsCode("wrong_message") { relayControlSyncAnswers(first["calls"][0].s(), relayControlSyncRefused(RelayRefusalCode.FORBIDDEN)) }
    }
    check("Station: the Portal's statuses in their classes") {
        for ((status, want) in listOf(200 to "confirm", 401 to "retry", 408 to "retry", 429 to "retry", 500 to "retry", 503 to "retry",
            400 to "refuse", 404 to "refuse", 409 to "refuse", 413 to "refuse", 415 to "refuse", 204 to "refuse",
            302 to "refuse", 403 to "stop_reporting")) {
            eq(answerOf(reportAnswer(status.toUShort())), want, "$status")
        }
    }

    // ------------------------------- delegated host work: envelopes and results
    // r9-vectors-host-envelope (host-work-v1 §11.5; planned, host role, feature
    // `host`): the device lists (log L and the file's `entries`), the builders
    // reproducing every `built` object byte for byte, and every check's
    // verdict through openEnvelope or acceptResult, with the plaintext an open
    // gives.
    val mail = load("r9-vectors-host-envelope")
    val mailEntry = mail["entries"].arr().associateBy { it["label"].s() }
    val mailObject = mail["objects"].arr().associateBy { it["label"].s() }
    val mailNow = mail["now"].l().toULong()
    fun mailList(chain: List<String>): MembershipLog {
        val log = logL()
        eq(log.extend(chain.map { Json.write(mailEntry.getValue(it)["entry"]) }, now).stop, null, "chain $chain")
        return log
    }
    // Every host key under its r9-vectors-keys name, and every host encryption key.
    fun mailStore(): AppKeyProvider {
        val store = SoftwareKeyStore()
        for ((name, k) in keys.obj()) {
            if (k !is Map<*, *>) continue
            val parts = k.obj()
            parts["host_key"]?.let { store.insertEd25519(name, unhex(it["secret_hex"].s())) }
            if (name.startsWith("host-")) parts["enc"]?.let { store.insertX25519(name, unhex(it["secret_hex"].s())) }
        }
        return store.provider()
    }
    fun encKey(name: String) = PublicKeyData(KeyAlg.X25519, unhex(keys[name]["enc"]["pub_hex"].s()))
    fun mailHost(h: Any?) = MailHostData(h["host_id"].s(), h["host_trust_gen"].l().toULong())
    fun mailFields(b: Any?) = MailFieldsData(
        b["account_id"].s(), b["genesis_hash"].s(), mailHost(b["sender"]), mailHost(b["recipient"]),
        b["recipient"]["enc_kid"].s(), b["id"].s(), b["created_at"].l().toULong(), b["expires_at"].l().toULong(),
        LogHead(b["signed_at_head"]["seq"].l().toULong(), b["signed_at_head"]["hash"].s()),
        // An envelope's item; a result has none.
        b["kind"]?.let { MailItemData(if (it == "task") ItemKind.TASK else ItemKind.MESSAGE, b["group_id"].s()) })
    // The keys it accepts, and every key it made (`generated`), by their key ids.
    fun mailRecipient(r: Any?) = MailRecipientData(
        r["host_id"].s(), r["host_trust_gen"].l().toULong(), r["keys"].arr().map { MailKeyData(it.s(), encKid(encKey(it.s()))) },
        r["generated"].arr().map { encKid(encKey(it.s())) })
    fun mailOutbox(o: Any?) = MailOutboxData(
        mailHost(o["recipient"]), o["item_id"].s())
    fun sha256(text: String) = hex(java.security.MessageDigest.getInstance("SHA-256").digest(utf8(text)))
    // A verdict as `expect` writes it; an open's plaintext against the object's.
    fun mailExpect(c: Any?, verdict: Map<String, Any?>, plain: String?) {
        val label = c["label"].s()
        eq(verdict, c["expect"].obj(), label)
        if (plain == null) return
        val sealed = mailObject.getValue(c["object"].s())["sealed"]
        if (sealed.obj().containsKey("plaintext")) eq(plain, sealed["plaintext"], label)
        else eq(listOf(utf8(plain).size.toLong(), sha256(plain)), listOf(sealed["plaintext_bytes"], sealed["plaintext_sha256"]), label)
    }
    fun mailSender(h: MailHostData) = mapOf("host_id" to h.hostId, "host_trust_gen" to h.hostTrustGen.toLong())
    fun envelopeVerdict(got: EnvelopeVerdictInfo): Pair<Map<String, Any?>, String?> = when (got) {
        is EnvelopeVerdictInfo.Open -> mapOf("verdict" to "open", "sender" to got.sender) to got.plainJson
        is EnvelopeVerdictInfo.Pending -> mapOf("verdict" to "pending", "host_id" to got.hostId, "host_trust_gen" to got.hostTrustGen.toLong()) to null
        is EnvelopeVerdictInfo.Refused -> mapOf("verdict" to "refused", "reason" to got.reason, "evidence" to got.evidence) to null
        is EnvelopeVerdictInfo.RefusedAuthenticated ->
            mapOf("verdict" to "refused_authenticated", "object_id" to got.objectId, "reason" to got.reason, "sender" to mailSender(got.senderHost)) to null
        is EnvelopeVerdictInfo.Unavailable -> mapOf("verdict" to "unavailable", "code" to got.code, "detail" to got.detail) to null
    }
    fun resultVerdict(got: ResultVerdictInfo): Pair<Map<String, Any?>, String?> = when (got) {
        is ResultVerdictInfo.Accepted -> mapOf("verdict" to "accepted", "sender" to got.sender) to got.plainJson
        is ResultVerdictInfo.NotDelivered -> mapOf("verdict" to "not_delivered", "sender" to got.sender, "reason" to got.reason) to got.plainJson
        is ResultVerdictInfo.Pending -> mapOf("verdict" to "pending", "host_id" to got.hostId, "host_trust_gen" to got.hostTrustGen.toLong()) to null
        is ResultVerdictInfo.Refused -> mapOf("verdict" to "refused", "reason" to got.reason, "evidence" to got.evidence) to null
        is ResultVerdictInfo.RefusedAuthenticated ->
            mapOf("verdict" to "refused_authenticated", "object_id" to got.objectId, "reason" to got.reason, "sender" to mailSender(got.senderHost)) to null
        is ResultVerdictInfo.Unavailable -> mapOf("verdict" to "unavailable", "code" to got.code, "detail" to got.detail) to null
    }
    check("host mail: the entries extend log L to their hashes") {
        for (e in mail["entries"].arr()) {
            val r = mailList(e["chain"].arr().map { it.s() }).extend(listOf(Json.write(e["entry"])), now)
            eq(r.stop, null, e["label"].s())
            eq(r.head.hash, e["entry_hash"], e["label"].s())
        }
    }
    check("host mail: the builders reproduce every built object; a fresh seal opens; what no builder seals is refused") {
        val store = mailStore()
        var built = 0
        for (o in mail["objects"].arr().filter { it["built"] == true && it["sealed"].obj().containsKey("plaintext") }) {
            val sealed = o["sealed"]
            val args = listOf(o["signed_with"].s(), sealed["plaintext"].s(), sealed["to"].s())
            val made = if (o["kind"] == "envelope") {
                sealEnvelopeWithIkm(store, args[0], mailFields(o["object"]["body"]), args[1], encKey(args[2]), unhex(sealed["ikmE_hex"].s()))
            } else {
                sealResultWithIkm(store, args[0], mailFields(o["object"]["body"]), args[1], encKey(args[2]), unhex(sealed["ikmE_hex"].s()))
            }
            eq(made, canonicalJson(Json.write(o["object"])), o["label"].s())
            built++
        }
        check(built >= 20) { "$built built" }
        val b = listOf("M7_add_host_b", "M8_enc_a", "M9_enc_b", "M10_add_host_evil", "M11_group")
        val toB = MailRecipientData("host-b", 1uL, listOf(MailKeyData("host-b-enc-1", encKid(encKey("host-b-enc-1")))), listOf(encKid(encKey("host-b-enc-1"))))
        val req = mailObject.getValue("request")
        val plain = req["sealed"]["plaintext"].s()
        val fresh = sealEnvelope(store, "host-a", mailFields(req["object"]["body"]), plain, encKey("host-b-enc-1"))
        eq(openEnvelope(fresh, mailList(b), toB, store, mailNow), EnvelopeVerdictInfo.Open(plain, "host:host-a"))
        // The builder seals a plaintext's canonical form only.
        val loose = mailObject.getValue("plaintext_not_canonical")
        val canonical = sealEnvelope(store, "host-a", mailFields(loose["object"]["body"]), loose["sealed"]["plaintext"].s(), encKey("host-b-enc-1"))
        eq((openEnvelope(canonical, mailList(b), toB, store, mailNow) as EnvelopeVerdictInfo.Open).plainJson, canonicalJson(loose["sealed"]["plaintext"].s()))
        val receipt = mailObject.getValue("delivered")
        val freshResult = sealResult(store, "host-b", mailFields(receipt["object"]["body"]), receipt["sealed"]["plaintext"].s(), encKey("host-a-enc-1"))
        val toA = MailRecipientData("host-a", 1uL, listOf(MailKeyData("host-a-enc-1", encKid(encKey("host-a-enc-1")))), listOf(encKid(encKey("host-a-enc-1"))))
        val row = mailOutbox(mail["checks"].arr().first { it["label"] == "delivered_accepted" }["outbox"])
        check(acceptResult(freshResult, mailList(b), toA, row, store, mailNow) is ResultVerdictInfo.Accepted) { "a fresh result is accepted" }
        val nul = mailObject.getValue("plaintext_null")
        throwsCode("null_value") { sealEnvelope(store, "host-a", mailFields(nul["object"]["body"]), nul["sealed"]["plaintext"].s(), encKey("host-b-enc-1")) }
        val dropped = mailObject.getValue("receipt_dropped_answer")
        throwsCode("malformed") { sealResult(store, "host-b", mailFields(dropped["object"]["body"]), dropped["sealed"]["plaintext"].s(), encKey("host-a-enc-1")) }
        // The enc_kid names the key sealed to.
        throwsCode("malformed") { sealEnvelope(store, "host-a", mailFields(req["object"]["body"]), plain, encKey("host-a-enc-1")) }
    }
    check("host mail: every envelope check's verdict (openEnvelope)") {
        val store = mailStore()
        var n = 0
        for (c in mail["checks"].arr().filter { it["call"] == "open_envelope" }) {
            val got = openEnvelope(Json.write(mailObject.getValue(c["object"].s())["object"]), mailList(c["chain"].arr().map { it.s() }),
                mailRecipient(c["receiver"]), store, c["now"].l().toULong())
            val (verdict, plain) = envelopeVerdict(got)
            mailExpect(c, verdict, plain)
            n++
        }
        check(n >= 60) { "$n checks" }
        // Through a platform provider (the JDK's crypto, as an app's
        // Keystore would): the request opens, and the re-signed copy's seal
        // doesn't (ProviderException.OpenFailed), so it is refused
        // authenticated, open_failed, as through the software store.
        val jdk = JdkKeys()
        val encB = keys["host-b-enc-1"]["enc"]
        jdk.addX25519("host-b-enc-1", unhex(encB["secret_hex"].s()), unhex(encB["pub_hex"].s()))
        for (label in listOf("request_opens", "resigned")) {
            val c = mail["checks"].arr().first { it["label"] == label }
            val got = openEnvelope(Json.write(mailObject.getValue(c["object"].s())["object"]), mailList(c["chain"].arr().map { it.s() }),
                mailRecipient(c["receiver"]), jdk, c["now"].l().toULong())
            val (verdict, plain) = envelopeVerdict(got)
            mailExpect(c, verdict, plain)
        }
        // A low-order `enc` (the zero point) doesn't open either: the XDH's
        // own refusal is OpenFailed too, never a provider failure.
        try {
            jdk.hpkeOpen("host-b-enc-1", ByteArray(32), ByteArray(16), ByteArray(0), ByteArray(0))
            throw AssertionError("a low-order enc opened")
        } catch (e: ProviderException.OpenFailed) {
        }
    }
    check("host mail: every result check's verdict (acceptResult)") {
        val store = mailStore()
        var n = 0
        for (c in mail["checks"].arr().filter { it["call"] == "accept_result" }) {
            val got = acceptResult(Json.write(mailObject.getValue(c["object"].s())["object"]), mailList(c["chain"].arr().map { it.s() }),
                mailRecipient(c["receiver"]), mailOutbox(c["outbox"]), store, c["now"].l().toULong())
            val (verdict, plain) = resultVerdict(got)
            mailExpect(c, verdict, plain)
            n++
        }
        check(n >= 20) { "$n checks" }
    }

    // ------------------------------------------------- a phone's native mail
    // r9-vectors-native-envelope (designs/offline-tasks.md §1, §7.3): the
    // entries extend log L, sealNativeEnvelopeWithIkm reproduces every built
    // object (a task's pad included), every check's verdict through
    // openNativeEnvelope (host role) or a host's reader, the standings and
    // recipients, and the phone's builders (the JDK's keys, as an Android
    // app's Keystore): the recipient, pin and head from its own list, the id
    // minted, a task over 4 KiB, signed under NativeMail (routine), opened by
    // the host as composed; what no host takes refused before signing.
    val nat = load("r9-vectors-native-envelope")
    val natEntry = nat["entries"].arr().associateBy { it["label"].s() }
    val natObject = nat["objects"].arr().associateBy { it["label"].s() }
    val natNow = nat["now"].l().toULong()
    val natClock = HostClock(natNow, 1000uL, "boot-1")
    val natWait = 24uL * 3600uL * 1000uL + 1uL
    val natB = listOf("N7_add_host_b", "N8_enc_b", "N9_add_desk")
    fun natList(chain: List<String>, waitEnded: Boolean = false): MembershipLog {
        val log = MembershipLog.verify(account, genesis, l, natClock)
        eq(log.extend(chain.map { Json.write(natEntry.getValue(it)["entry"]) }, natClock).stop, null, "chain $chain")
        if (waitEnded) log.advance(HostClock(natNow + natWait, 1000uL + natWait, "boot-1"))
        return log
    }
    // Every device key under <name>/auth, every host key and host encryption
    // key under its name.
    fun natStore(): AppKeyProvider {
        val store = SoftwareKeyStore()
        for ((name, k) in keys.obj()) {
            if (k !is Map<*, *>) continue
            val parts = k.obj()
            parts["host_key"]?.let { store.insertEd25519(name, unhex(it["secret_hex"].s())) }
            if (name.startsWith("host-")) parts["enc"]?.let { store.insertX25519(name, unhex(it["secret_hex"].s())) }
            parts["auth"]?.let {
                when (it["alg"]) {
                    "p256" -> store.insertP256("$name/auth", unhex(it["secret_hex"].s()))
                    "ed25519" -> store.insertEd25519("$name/auth", unhex(it["secret_hex"].s()))
                }
            }
        }
        return store.provider()
    }
    // What a receiver reads: a task's pad dropped.
    fun unpadded(text: String): String {
        val v = Json.parse(text).obj().toMutableMap()
        if (v["kind"] == "task") v.remove("pad")
        return canonicalJson(Json.write(v))
    }
    fun natVerdict(got: NativeVerdictInfo): Pair<Map<String, Any?>, String?> = when (got) {
        is NativeVerdictInfo.Open -> mapOf("verdict" to "open", "sender" to got.sender) to got.plainJson
        is NativeVerdictInfo.Pending -> mapOf("verdict" to "pending", "device_id" to got.deviceId) to null
        is NativeVerdictInfo.Refused -> mapOf("verdict" to "refused", "reason" to got.reason, "evidence" to got.evidence) to null
        is NativeVerdictInfo.RefusedAuthenticated -> {
            val v = mutableMapOf<String, Any?>("verdict" to "refused_authenticated", "object_id" to got.objectId, "reason" to got.reason, "device_id" to got.deviceId)
            got.closed?.let { v["closed"] = mapOf("task_id" to it.taskId, "workflow_id" to it.workflowId, "expires_at" to it.expiresAt.toLong()) }
            v to null
        }
        is NativeVerdictInfo.Unavailable -> mapOf("verdict" to "unavailable", "code" to got.code, "detail" to got.detail) to null
    }
    fun natMail(label: String): NativeMailData {
        val b = natObject.getValue(label)["object"]["body"]
        return NativeMailData(b["sender"]["device_id"].s(), b["recipient"]["host_id"].s(), b["created_at"].l().toULong(), b["expires_at"].l().toULong())
    }
    fun natStop(text: String): NativeStopData {
        val v = Json.parse(text)
        val taskId = v["task_id"].s()
        return when (v["kind"].s()) {
            "cancel" -> NativeStopData.Cancel(taskId)
            else -> NativeStopData.Interrupt(taskId, v.obj()["rollback"]?.let { it["task_id"].s() })
        }
    }
    fun toHostB() = mailRecipient(mapOf("host_id" to "host-b", "host_trust_gen" to 1L, "keys" to listOf("host-b-enc-1"), "generated" to listOf("host-b-enc-1")))
    check("native mail: the entries extend log L to their hashes") {
        for (e in nat["entries"].arr()) {
            val r = natList(e["chain"].arr().map { it.s() }).extend(listOf(Json.write(e["entry"])), natClock)
            eq(r.stop, null, e["label"].s())
            eq(r.head.hash, e["entry_hash"], e["label"].s())
        }
    }
    check("native mail: the builder reproduces every built object (a task's pad included)") {
        val store = natStore()
        var built = 0
        for (o in nat["objects"].arr().filter { it["kind"] == "native" && it["built"] == true && it["sealed"].obj().containsKey("plaintext") }) {
            val b = o["object"]["body"]
            val fields = NativeFieldsData(
                b["account_id"].s(), b["genesis_hash"].s(), b["sender"]["device_id"].s(), mailHost(b["recipient"]),
                b["recipient"]["enc_kid"].s(), b["id"].s(), b["created_at"].l().toULong(), b["expires_at"].l().toULong(),
                LogHead(b["signed_at_head"]["seq"].l().toULong(), b["signed_at_head"]["hash"].s()))
            val sealed = o["sealed"]
            val made = sealNativeEnvelopeWithIkm(store, o["signed_with"].s(), fields, sealed["plaintext"].s(), encKey(sealed["to"].s()), unhex(sealed["ikmE_hex"].s()))
            eq(made, canonicalJson(Json.write(o["object"])), o["label"].s())
            built++
        }
        check(built >= 10) { "$built built" }
    }
    check("native mail: every check's verdict (openNativeEnvelope; a host's reader, openEnvelope)") {
        val store = natStore()
        var n = 0
        for (c in nat["checks"].arr()) {
            val label = c["label"].s()
            val obj = natObject.getValue(c["object"].s())
            val log = natList(c["chain"].arr().map { it.s() }, c.obj()["wait_ended"] == true)
            val now = c["now"].l().toULong()
            if (c["call"] == "open_native_envelope") {
                val (verdict, plain) = natVerdict(openNativeEnvelope(Json.write(obj["object"]), log, mailRecipient(c["receiver"]), store, now))
                eq(verdict, c["expect"].obj(), label)
                if (plain != null) {
                    val sealed = obj["sealed"]
                    if (sealed.obj().containsKey("plaintext")) eq(plain, unpadded(sealed["plaintext"].s()), label)
                    else eq(listOf(utf8(plain).size.toLong(), sha256(plain)), listOf(sealed["plaintext_bytes"], sealed["plaintext_sha256"]), label)
                }
            } else {
                val (verdict, _) = envelopeVerdict(openEnvelope(Json.write(obj["object"]), log, mailRecipient(c["receiver"]), store, now))
                eq(verdict, c["expect"].obj(), label)
            }
            n++
        }
        check(n >= 70) { "$n checks" }
    }
    check("native mail: standings and recipients (nativeMailStanding, nativeMailRecipient)") {
        for (c in nat["standings"].arr()) {
            val got = nativeMailStanding(natList(c["chain"].arr().map { it.s() }, c.obj()["wait_ended"] == true), c["device_id"].s(), c["signed_seq"].l().toULong())
            eq(got ?: "holds", c["expect"], c["label"].s())
        }
        for (c in nat["recipients"].arr()) {
            val got = when (val r = nativeMailRecipient(natList(c["chain"].arr().map { it.s() }), c["host_id"].s())) {
                is NativeRecipientInfo.Recipient -> {
                    val key = c["expect"]["key"].s()
                    eq(r.encKid, encKid(encKey(key)), c["label"].s())
                    mapOf("host_id" to r.host.hostId, "host_trust_gen" to r.host.hostTrustGen.toLong(), "enc_kid" to r.encKid, "key" to key)
                }
                is NativeRecipientInfo.NoRecipient -> mapOf("reason" to r.reason)
            }
            eq(got, c["expect"].obj(), c["label"].s())
        }
    }
    check("native mail: the phone's builders seal what the host opens; what no host takes is refused") {
        val host = natStore()
        val phone = JdkKeys()
        val dev = keys["dev-phone"]["auth"]
        phone.addP256("dev-phone/auth", unhex(dev["secret_hex"].s()), unhex(dev["pub_hex"].s()))
        val desk = keys["dev-desk"]["auth"]
        phone.addEd25519("dev-desk/auth", unhex(desk["secret_hex"].s()), unhex(desk["pub_hex"].s()))
        fun opened(o: NativeMailObject) = openNativeEnvelope(o.objectJson, natList(natB), toHostB(), host, natNow)
        fun sameBody(o: NativeMailObject, label: String) {
            val got = Json.parse(o.objectJson)["body"].obj().toMutableMap()
            val want = natObject.getValue(label)["object"]["body"].obj().toMutableMap()
            eq(got["id"], o.id, label)
            check(got["id"] != want["id"]) { "$label: the id is minted" }
            for (v in listOf(got, want)) { v.remove("id"); v.remove("sealed_hash") }
            eq(got, want, label)
        }
        val t = Json.parse(natObject.getValue("task")["sealed"]["plaintext"].s())
        val task = nativeMailSealTask(phone, "dev-phone/auth", natList(natB), natMail("task"), Json.write(t["task"]))
        sameBody(task, "task")
        check(utf8(task.objectJson).size > 4096) { "a task over 4 KiB" }
        eq(opened(task), NativeVerdictInfo.Open(unpadded(natObject.getValue("task")["sealed"]["plaintext"].s()), "member:dev-phone"))
        for (label in listOf("cancel", "interrupt", "interrupt_rollback")) {
            val text = natObject.getValue(label)["sealed"]["plaintext"].s()
            val stop = nativeMailSealStop(phone, "dev-phone/auth", natList(natB), natMail(label), natStop(text))
            sameBody(stop, label)
            check(utf8(stop.objectJson).size <= 4096) { "$label: a stop at most 4 KiB" }
            eq(opened(stop), NativeVerdictInfo.Open(text, "member:dev-phone"), label)
        }
        val d = Json.parse(natObject.getValue("task_desk")["sealed"]["plaintext"].s())
        val deskTask = nativeMailSealTask(phone, "dev-desk/auth", natList(natB), natMail("task_desk"), Json.write(d["task"]))
        eq((opened(deskTask) as NativeVerdictInfo.Open).sender, "member:dev-desk")
        // Every signature a routine NativeMail one, its body shown.
        eq(phone.requests.size, 5)
        for (r in phone.requests) {
            eq(r.purpose, SigningPurpose.NATIVE_MAIL)
            eq(r.freshConfirmation, false)
            eq(r.label, "atem-native-envelope-v1")
            eq(Json.parse(r.bodyJson!!)["type"], "atem-native-envelope")
        }
        // Refused before anything is signed, naming why.
        val cancel = natStop(natObject.getValue("cancel")["sealed"]["plaintext"].s())
        val m0 = natMail("cancel")
        val store = natStore()
        fun refused(mail: NativeMailData, key: String, why: String) {
            try {
                nativeMailSealStop(store, key, natList(natB), mail, cancel)
            } catch (e: AtemException) {
                eq(e.codeOf(), "malformed", why)
                check(e.detailOf()!!.endsWith(why)) { "$why: ${e.detailOf()}" }
                return
            }
            throw AssertionError("$why: sealed")
        }
        refused(m0.copy(hostId = "host-z"), "dev-phone/auth", "unknown_host")
        refused(m0.copy(hostId = "host-a"), "dev-phone/auth", "no_host_enc_key")
        refused(m0.copy(deviceId = "dev-ipad"), "dev-ipad/auth", "removed_sender")
        refused(m0.copy(deviceId = "svc-discord"), "svc-discord/auth", "not_a_native")
        refused(m0, "dev-desk/auth", "auth_key_mismatch")
        refused(m0.copy(expiresAt = m0.createdAt), "dev-phone/auth", "times")
        val id = (cancel as NativeStopData.Cancel).taskId
        throwsCode("malformed") { nativeMailSealStop(store, "dev-phone/auth", natList(natB), m0, NativeStopData.Interrupt(id, id)) }
    }

    // r9-vectors-mailbox-calls' natives' parts: heads with the native
    // mailbox, natives' objects' hash, every native's put of the scenarios
    // read as one and answered, and a phone's put frame. Its put_checks are
    // the Station's native_put_check, in the crate it links, not the
    // bindings.
    val mcalls = load("r9-vectors-mailbox-calls")
    fun fill(c: Any?): String {
        val f = c.obj()["wire_fill"] ?: return c["wire"].s()
        return f["prefix"].s() + f["fill"].s().repeat(f["count"].l().toInt()) + f["suffix"].s()
    }
    fun mhead(h: Any?) = h?.let { RelayMailboxHead(it["mailbox_id"].s(), it["head"].l().toULong()) }
    check("native mailbox: heads with the native mailbox (relayDecodeToHostWith)") {
        val readers = mapOf("strict" to RelayAccept(false, false), "mailbox" to RelayAccept(true, false),
            "native_mail" to RelayAccept(false, true), "both" to RelayAccept(true, true))
        var natives = 0
        for (c in mcalls["heads"].arr()) {
            val accept = readers.getValue(c["reader"].s())
            if (c.obj().containsKey("code")) {
                throwsCode(c["code"].s()) { relayDecodeToHostWith(fill(c), accept) }
                continue
            }
            val got = relayDecodeToHostWith(fill(c), accept)
            eq(got.mailbox, mhead(c["accepts"].obj()["mailbox"]), c["name"].s())
            eq(got.nativeMailbox, mhead(c["accepts"].obj()["native_mailbox"]), c["name"].s())
            if (got.nativeMailbox != null) natives++
        }
        check(natives >= 2) { "$natives native heads" }
        for (sc in mcalls["scenarios"].arr()) {
            for (e in sc["events"].arr().filter { it["event"] == "heads" && it.obj()["native_mail"] == true }) {
                val got = relayDecodeToHostWith(e["answer"].s(), RelayAccept(e.obj()["host_senders"] == true, true))
                eq(got.nativeMailbox, mhead(e["expect"].obj()["native_mailbox"]), sc["name"].s())
            }
        }
    }
    check("native mailbox: natives' objects and puts (mailboxObjectHash, relayMailboxDecodeToStation, relayMailboxPut)") {
        for (o in mcalls["native_objects"].arr()) eq(mailboxObjectHash(Json.write(o["object"])), o["object_hash"], o["label"].s())
        var n = 0
        for (sc in mcalls["scenarios"].arr()) {
            for (e in sc["events"].arr().filter { it["event"] == "native_put" && it.obj().containsKey("call") }) {
                val read = try {
                    relayMailboxDecodeToStation(e["call"].s())
                } catch (err: AtemException) {
                    eq(e["expect"]["outcome"], "dropped", sc["name"].s())
                    continue
                }
                when (read) {
                    is RelayMailboxToStation.NativeMailboxPut -> {
                        val b = Json.parse(e["call"].s())["object"]["body"]
                        eq(read.objectHash, mailboxObjectHash(read.objectJson), sc["name"].s())
                        eq(listOf(read.body.deviceId, read.body.id, read.body.sealedHash), listOf(b["sender"]["device_id"], b["id"], b["sealed_hash"]), sc["name"].s())
                        n++
                    }
                    is RelayMailboxToStation.MailboxPut -> eq(e["expect"]["code"], "forbidden", sc["name"].s())
                    else -> throw AssertionError("${sc["name"]}: not a put")
                }
                e.obj()["answer"]?.let { eq(relayMailboxAnswers(e["call"].s(), it.s()), RelayMailboxVerdict.ANSWERS, sc["name"].s()) }
            }
        }
        check(n >= 30) { "$n natives' puts" }
        val first = mcalls["native_objects"][0]
        val frame = relayMailboxPut("55aa5bab-e253-4b6c-a83f-c86e6b028aa1", Json.write(first["object"]))
        val read = relayMailboxDecodeToStation(frame) as RelayMailboxToStation.NativeMailboxPut
        eq(listOf(read.requestId, read.objectHash), listOf("55aa5bab-e253-4b6c-a83f-c86e6b028aa1", first["object_hash"]))
        throwsCode("malformed") { relayMailboxPut("not-an-id", Json.write(first["object"])) }
    }

    // ------------------------------------------------------------ recovery
    fun kit1() = RecoveryKitHandle.read(unhex(rec["R_hex"].s()), rec["kit"]["account_id"].s(), rec["kit"]["genesis_hash"].s(), unhex(rec["kit"]["kit_tag_hex"].s()))
    check("kit 1: tag, recovery key, X25519 key") {
        val kit = kit1()
        eq(hex(kit.kitTag()), rec["kit"]["kit_tag_hex"])
        eq(hex(kit.recoveryKey().raw), hex(b64u(rec["recovery_key"]["pub"].s())))
        eq(hex(kit.x25519Public()), rec["recovery_key_x25519_pub_hex"])
        eq(hex(ed25519PublicToX25519(PublicKeyData(KeyAlg.ED25519, b64u(rec["recovery_key"]["pub"].s())))), rec["recovery_key_x25519_pub_hex"])
        eq(hashFields(listOf(utf8("atem-r9-test-key"), utf8("recovery kit R"))), rec["R_hex"])
    }
    check("a mistyped kit is refused") {
        val tag = unhex(rec["kit"]["kit_tag_hex"].s())
        tag[0] = (tag[0].toInt() xor 1).toByte()
        throwsCode("kit_tag_mismatch") { RecoveryKitHandle.read(unhex(rec["R_hex"].s()), rec["kit"]["account_id"].s(), rec["kit"]["genesis_hash"].s(), tag) }
    }
    check("K backups: hash, open with kit 1, refused by kit 2") {
        val kb = rec["k_backup"]
        eq(parseKBackup(Json.write(kb["wire"])).backupHash, kb["backup_hash"])
        val out = openKBackup(Json.write(kb["wire"]), kit1())
        val plain = Json.parse(kb["plain_jcs"].s())["keys"].arr()
        eq(out.map { it.kid }, plain.map { it["kid"] })
        eq(out.map { hex(it.k) }, plain.map { hex(b64u(it["k"].s())) })
        val k2 = rec["kit_2"]
        val kit2 = RecoveryKitHandle.read(unhex(k2["R_hex"].s()), k2["kit"]["account_id"].s(), k2["kit"]["genesis_hash"].s(), unhex(k2["kit"]["kit_tag_hex"].s()))
        throwsCode("backup_invalid") { openKBackup(Json.write(kb["wire"]), kit2) }
        openKBackup(Json.write(k2["k_backup_resealed"]["wire"]), kit2)
        eq(parseKBackup(Json.write(rec["k_backup_bad_ct"]["wire"])).backupHash, rec["k_backup_bad_ct"]["backup_hash"])
        throwsCode("backup_invalid") { openKBackup(Json.write(rec["k_backup_bad_ct"]["wire"]), kit1()) }
    }
    check("recovery entry hash") { eq(signedObjectInfo(Json.write(rec["recovery_entry"]["entry"])).entryHash, rec["recovery_entry_hash"]) }
    fun restore() = RestoreSession.read(unhex(rec["R_hex"].s()), rec["kit"]["account_id"].s(), rec["kit"]["genesis_hash"].s(), unhex(rec["kit"]["kit_tag_hex"].s()))
    check("restore: a substitute chain is refused by the kit's anchor") {
        val s = restore()
        throwsCode("genesis_mismatch") {
            s.attempt(rec["substitute_chain"]["entries"].arr().map { entry(it.s()) }, Json.write(rec["substitute_chain"]["backup"]["wire"]), emptyList(), now)
        }
        eq(s.kStored(), false)
    }
    check("restore: no host reachable withholds; a host head confirms") {
        val s = restore()
        val entries = l + entry("KB7")
        throwsCode("no_host_reachable") { s.attempt(entries, Json.write(rec["k_backup"]["wire"]), emptyList(), now) }
        eq(s.waitingForHosts(), listOf("host-a"))
        val r = s.attempt(entries, Json.write(rec["k_backup"]["wire"]), listOf(HostAcceptPair(Json.write(hs["init"]), Json.write(hs["accept"]))), now)
        eq(r.head.seq, 7uL)
        eq(r.keys.map { it.kid }, listOf("b982533d", "1f2e3d4c"))
        eq(s.kStored(), true)
        eq(s.mayRotateK("dev-newmac"), false)
    }

    // ------------------------------------------------------------- channel
    check("accept: th2 and sig_h") {
        eq(hostAcceptTh2(Json.write(hs["init"]), Json.write(hs["accept"])), hs["th2_hex"])
        eq(hex(signingInput(SignLabelKind.CHANNEL_HOST, unhex(hs["th2_hex"].s()))), hs["sig_h_input_hex"])
        verifySignature(PublicKeyData(KeyAlg.ED25519, unhex(hs["inputs"]["host_key_pub_hex"].s())), SignLabelKind.CHANNEL_HOST, unhex(hs["th2_hex"].s()), unhex(hs["sig_h_hex"].s()))
        eq(verifyHostAccept(Json.write(hs["init"]), Json.write(hs["accept"]), logL()), LogHead(hs["inputs"]["head"]["seq"].l().toULong(), hs["inputs"]["head"]["hash"].s()))
    }
    check("a rewritten head fails sig_h") {
        val neg = hs["negative"].arr().first { it["case"] == "tampered_head" }
        val accept = LinkedHashMap(hs["accept"].obj())
        accept["head"] = neg["head"]
        eq(hostAcceptTh2(Json.write(hs["init"]), Json.write(accept)), neg["th2_hex"])
        throwsCode("handshake_failed") { verifyHostAccept(Json.write(hs["init"]), Json.write(accept), logL()) }
    }
    check("sig_c over th3") {
        eq(hex(signingInput(SignLabelKind.CHANNEL_CLIENT, unhex(hs["th3_hex"].s()))), hs["sig_c_input_hex"])
        val pub = PublicKeyData(KeyAlg.P256, unhex(hs["inputs"]["client_auth_pub_hex"].s()))
        verifySignature(pub, SignLabelKind.CHANNEL_CLIENT, unhex(hs["th3_hex"].s()), unhex(hs["sig_c_hex"].s()))
        val bad = unhex(hs["th3_hex"].s())
        bad[0] = (bad[0].toInt() xor 1).toByte()
        throwsCode("bad_signature") { verifySignature(pub, SignLabelKind.CHANNEL_CLIENT, bad, unhex(hs["sig_c_hex"].s())) }
    }

    // ------------------------------------------------------- browser grant
    check("browser grant: hash, issuer signature, sig_c") {
        val g = Json.write(grant["grant"])
        val info = parseBrowserGrant(g)
        eq(info.grantHash, grant["grant_hash_hex"])
        eq(info.issuer, "dev-phone")
        eq(info.ops, listOf("view"))
        eq(info.sessionId, "ses-aaaaaaaaaaaa")
        eq(hex(signedObjectInfo(g).signingInput), grant["signing_input_hex"])
        verifySignedObject(g, PublicKeyData(KeyAlg.P256, unhex(keys["dev-phone"]["auth"]["pub_hex"].s())))
        throwsCode("bad_signature") { verifySignedObject(g, PublicKeyData(KeyAlg.P256, unhex(keys["dev-mac"]["auth"]["pub_hex"].s()))) }
        verifySignature(PublicKeyData(KeyAlg.P256, unhex(keys["browser"]["pub_hex"].s())), SignLabelKind.CHANNEL_CLIENT, unhex(grant["th3_hex"].s()), unhex(grant["sig_c_hex"].s()))
    }

    // ---------------------------------------------------------------- push
    val nowP = push["verifier_now"].l().toULong()
    check("open hints verify and open for their device only (Kotlin HPKE through the foreign trait)") {
        push["open"].arr().forEachIndexed { i, h ->
            val d = push["open_details"][i]
            val hint = verifyPushHint(Json.write(h), logL(), nowP, PushVerifier.CLIENT)
            eq(hint.state(), HintStateInfo.Open(d["device_id"].s(), d["enc_kid"].s(), d["sealed_hash"].s()))
            eq(hex(signedObjectInfo(Json.write(h)).signingInput), d["signing_input_hex"])
            val device = d["device_id"].s()
            val keysJdk = JdkKeys()
            keysJdk.addX25519("enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
            val plain = Json.parse(d["plain_jcs"].s())
            eq(hint.open(keysJdk, "enc", device), HintContent.Approval(plain["tool"].s(), plain["summary"].s()))
            val other = if (device == "dev-phone") "dev-mac" else "dev-phone"
            throwsCode("malformed") { hint.open(keysJdk, "enc", other) }
        }
    }
    // The task_status hints (designs/offline-tasks.md §4.4).
    check("task_status hints verify and open for their sender only") {
        push["task_status"].arr().forEachIndexed { i, h ->
            val d = push["task_status_details"][i]
            val hint = verifyPushHint(Json.write(h), logL(), nowP, PushVerifier.CLIENT)
            eq(hint.state(), HintStateInfo.TaskStatus(d["device_id"].s(), d["enc_kid"].s(), d["sealed_hash"].s()))
            eq(hex(signedObjectInfo(Json.write(h)).signingInput), d["signing_input_hex"])
            hint.checkSealed()
            eq(hint.createdAt(), h["body"]["created_at"].l().toULong())
            eq(hint.expiresAt(), h["body"]["expires_at"].l().toULong())
            val b = h["body"]
            eq(hint.task(), TaskHintRef(b["account_id"].s(), b["genesis_hash"].s(), b["host_id"].s(), b["host_trust_gen"].l().toULong(), b["hint_id"].s()))
            throwsCode("malformed") { hint.approval() }
            eq(Json.parse(hint.ackJson()), push["task_status_acks"][i])
            val device = d["device_id"].s()
            val keysJdk = JdkKeys()
            keysJdk.addX25519("enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
            val f = d["facts"]
            val status = itemStatusRead(f["state"].s())!!
            val reason = if (f["detail"].s() == "") null else itemReasonRead(status, f["detail"].s())!!
            eq(hint.open(keysJdk, "enc", device), HintContent.TaskStatus(f["task_id"].s(), status, reason))
            val other = if (device == "dev-phone") "dev-mac" else "dev-phone"
            throwsCode("malformed") { hint.open(keysJdk, "enc", other) }
        }
    }
    check("task_status hints: refusals, a later hint dominating, refused facts and acks") {
        val hints = push["task_status"].arr()
        fun verdict(offer: HintOffer) = when (offer) {
            HintOffer.ACCEPTED -> "accepted"
            HintOffer.IDEMPOTENT -> "idempotent"
            HintOffer.IGNORED_AFTER_RESOLVED -> "ignored_after_resolved"
        }
        for (c in push["task_status_invalid"].arr()) {
            for (field in listOf("client", "relay")) {
                val v = if (field == "client") PushVerifier.CLIENT else PushVerifier.RELAY
                val at = c["now"].l().toULong()
                val book = PushHintBook()
                for (i in c["book"].arr()) book.offer(verifyPushHint(Json.write(hints[(i as Long).toInt()]), logL(), at, v))
                val got = try {
                    verdict(book.offer(verifyPushHint(Json.write(c["hint"]), logL(), at, v)))
                } catch (e: AtemException) {
                    e.codeOf()
                }
                eq(got, c[field], "${c["name"]} ($field)")
            }
        }
        for (seq in push["task_status_sequences"].arr()) {
            val book = PushHintBook()
            val verdicts = seq["hints"].arr().map {
                verdict(book.offer(verifyPushHint(Json.write(hints[(it as Long).toInt()]), logL(), nowP, PushVerifier.RELAY)))
            }
            eq(verdicts, seq["verdicts"], seq["name"].s())
        }
        // Well signed and well sealed, but sealed facts the sender refuses:
        // verified and kept, refused at open.
        for (c in push["task_status_invalid_facts"].arr()) {
            for (verifier in listOf(PushVerifier.CLIENT, PushVerifier.RELAY)) {
                verifyPushHint(Json.write(c["hint"]), logL(), nowP, verifier)
            }
            val hint = verifyPushHint(Json.write(c["hint"]), logL(), nowP, PushVerifier.CLIENT)
            hint.checkSealed()
            val device = c["device_id"].s()
            val keysFor = JdkKeys()
            keysFor.addX25519("enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
            throwsCode(c["code"].s()) { hint.open(keysFor, "enc", device) }
        }
        // The unlock verifier refuses a task hint; an approval hint names no task.
        throwsCode("malformed") { verifyUnlockHint(Json.write(hints[0]), logL(), nowP, PushVerifier.CLIENT) }
        throwsCode("malformed") { verifyPushHint(Json.write(push["open"][0]), logL(), nowP, PushVerifier.CLIENT).task() }
        // The ack entries, and those of the kind that don't read.
        val acks = hints.map { verifyPushHint(Json.write(it), logL(), nowP, PushVerifier.CLIENT).ackJson() }
        eq(parsePushAck(pushAckMessage(acks)), acks)
        eq(acks.map { Json.parse(it) }, push["task_status_acks"].arr())
        for (c in push["task_status_invalid_acks"].arr()) {
            throwsCode("malformed") { pushAckMessage(listOf(Json.write(c["ack"]))) }
        }
    }
    // The astation_message hints (designs/messages-and-tasks.md §4.3): an
    // agent's message to the people in Astation, one hint to each member
    // device holding manage; its own verifier and object, as an unlock's and
    // a key need's.
    check("astation_message hints verify and open for their recipient only") {
        val hints = push["astation_message"].arr()
        eq(hints.size, 4)
        hints.forEachIndexed { i, h ->
            val d = push["astation_message_details"][i]
            val hint = verifyAstationMessageHint(Json.write(h), logL(), nowP, PushVerifier.CLIENT)
            eq(verifyAstationMessageHint(Json.write(h), logL(), nowP, PushVerifier.RELAY).json(), hint.json())
            eq(hex(signedObjectInfo(Json.write(h)).signingInput), d["signing_input_hex"])
            hint.checkSealed()
            val b = h["body"]
            eq(hint.createdAt(), b["created_at"].l().toULong())
            eq(hint.expiresAt(), b["expires_at"].l().toULong())
            eq(hint.hint(), TaskHintRef(b["account_id"].s(), b["genesis_hash"].s(), b["host_id"].s(), b["host_trust_gen"].l().toULong(), b["hint_id"].s()))
            val device = d["device_id"].s()
            eq(hint.deviceId(), device)
            eq(hint.encKid(), d["enc_kid"])
            eq(hint.sealedHash(), d["sealed_hash"])
            eq(Json.parse(hint.ackJson()), push["astation_message_acks"][i])
            val keysJdk = JdkKeys()
            keysJdk.addX25519("enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
            val f = d["facts"]
            eq(hint.open(keysJdk, "enc", device), AstationMessageInfo(f["message_id"].s(), f.obj()["from_session"] as String?, f["text"].s()))
            val other = if (device == "dev-phone") "dev-mac" else "dev-phone"
            throwsCode("malformed") { hint.open(keysJdk, "enc", other) }
        }
    }
    check("astation_message hints: refusals, sequences, refused facts, the other kinds and acks") {
        val hints = push["astation_message"].arr()
        fun verdict(offer: HintOffer) = when (offer) {
            HintOffer.ACCEPTED -> "accepted"
            HintOffer.IDEMPOTENT -> "idempotent"
            HintOffer.IGNORED_AFTER_RESOLVED -> "ignored_after_resolved"
        }
        val invalid = push["astation_message_invalid"].arr()
        eq(invalid.size, 29)
        for (c in invalid) {
            for (field in listOf("client", "relay")) {
                val v = if (field == "client") PushVerifier.CLIENT else PushVerifier.RELAY
                val at = c["now"].l().toULong()
                val book = PushHintBook()
                for (i in c["book"].arr()) book.offerAstationMessage(verifyAstationMessageHint(Json.write(hints[(i as Long).toInt()]), logL(), at, v))
                val got = try {
                    verdict(book.offerAstationMessage(verifyAstationMessageHint(Json.write(c["hint"]), logL(), at, v)))
                } catch (e: AtemException) {
                    e.codeOf()
                }
                eq(got, c[field], "${c["name"]} ($field)")
            }
        }
        // Nothing dominates a message's hint: the same bytes again are
        // idempotent, another hint for the same message and device a
        // duplicate.
        val sequences = push["astation_message_sequences"].arr()
        eq(sequences.size, 6)
        for (seq in sequences) {
            val book = PushHintBook()
            val verdicts = seq["hints"].arr().map {
                try {
                    verdict(book.offerAstationMessage(verifyAstationMessageHint(Json.write(hints[(it as Long).toInt()]), logL(), nowP, PushVerifier.RELAY)))
                } catch (e: AtemException) {
                    e.codeOf()
                }
            }
            eq(verdicts, seq["verdicts"], seq["name"].s())
        }
        // Well signed and well sealed, but sealed facts the recipient
        // refuses: verified and kept, refused at open.
        val refusedFacts = push["astation_message_invalid_facts"].arr()
        eq(refusedFacts.size, 11)
        for (c in refusedFacts) {
            for (verifier in listOf(PushVerifier.CLIENT, PushVerifier.RELAY)) {
                verifyAstationMessageHint(Json.write(c["hint"]), logL(), nowP, verifier)
            }
            val hint = verifyAstationMessageHint(Json.write(c["hint"]), logL(), nowP, PushVerifier.CLIENT)
            hint.checkSealed()
            val device = c["device_id"].s()
            val keysFor = JdkKeys()
            keysFor.addX25519("enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
            throwsCode(c["code"].s()) { hint.open(keysFor, "enc", device) }
        }
        // Each kind's verifier refuses the other kinds' hints (approvals
        // and task hints share verifyPushHint).
        val crossKind = push["astation_message_cross_kind"].arr()
        eq(crossKind.size, 9)
        for (c in crossKind) {
            val source = push[c["from"].s()]
            val hint = Json.write(if (c["index"] != null) source[(c["index"] as Long).toInt()] else source)
            for (v in listOf(PushVerifier.CLIENT, PushVerifier.RELAY)) {
                throwsCode(c["code"].s()) {
                    when (c["verifier"].s()) {
                        "astation_message" -> verifyAstationMessageHint(hint, logL(), nowP, v)
                        "unlock" -> verifyUnlockHint(hint, logL(), nowP, v)
                        "key" -> verifyKeyHint(hint, logL(), nowP, v)
                        else -> verifyPushHint(hint, logL(), nowP, v)
                    }
                }
            }
        }
        // The ack entries, and those of the kind that don't read.
        val acks = hints.map { verifyAstationMessageHint(Json.write(it), logL(), nowP, PushVerifier.CLIENT).ackJson() }
        eq(parsePushAck(pushAckMessage(acks)), acks)
        eq(acks.map { Json.parse(it) }, push["astation_message_acks"].arr())
        val badAcks = push["astation_message_invalid_acks"].arr()
        eq(badAcks.size, 9)
        for (c in badAcks) {
            throwsCode("malformed") { pushAckMessage(listOf(Json.write(c["ack"]))) }
        }
    }
    check("resolved and seen") {
        val r = verifyPushHint(Json.write(push["resolved"]), logL(), nowP, PushVerifier.CLIENT)
        eq(r.state(), HintStateInfo.Resolved("answered_remote", push["resolved"]["body"]["resolved_at"].l().toULong()))
        val seen = verifySeen(Json.write(push["seen"]), logL())
        eq(seen.deviceId, "dev-phone")
        eq(seen.seenAt, push["seen"]["body"]["seen_at"].l().toULong())
        eq(hex(signedObjectInfo(Json.write(push["seen"])).signingInput), push["seen_signing_input_hex"])
        eq(seenInWindow(Json.write(push["seen"]), logL(), push["open"][0]["body"]["created_at"].l().toULong()), true)
    }
    check("invalid hints are refused for their reason") {
        for (verifier in listOf(PushVerifier.CLIENT, PushVerifier.RELAY)) {
            throwsCode("skew") { verifyPushHint(Json.write(push["invalid"][0]["hint"]), logL(), nowP, verifier) }
            throwsCode("invalid_times") { verifyPushHint(Json.write(push["invalid"][1]["hint"]), logL(), nowP, verifier) }
            throwsCode("invalid_times") { verifyPushHint(Json.write(push["invalid"][2]["hint"]), logL(), nowP, verifier) }
        }
        val book = PushHintBook()
        eq(book.offer(verifyPushHint(Json.write(push["open"][0]), logL(), nowP, PushVerifier.CLIENT)), HintOffer.ACCEPTED)
        eq(book.offer(verifyPushHint(Json.write(push["open"][0]), logL(), nowP, PushVerifier.CLIENT)), HintOffer.IDEMPOTENT)
        throwsCode("duplicate") { book.offer(verifyPushHint(Json.write(push["invalid"][3]["hint"]), logL(), nowP, PushVerifier.CLIENT)) }
    }
    check("a resolved dominates its opens in either order") {
        val book = PushHintBook()
        eq(book.offer(verifyPushHint(Json.write(push["resolved"]), logL(), nowP, PushVerifier.CLIENT)), HintOffer.ACCEPTED)
        eq(book.offer(verifyPushHint(Json.write(push["open"][0]), logL(), nowP, PushVerifier.CLIENT)), HintOffer.IGNORED_AFTER_RESOLVED)
        eq(book.isResolved(verifyPushHint(Json.write(push["open"][1]), logL(), nowP, PushVerifier.CLIENT).approval()), true)
    }
    check("tampered created_at fails the signature") {
        val h = Json.parse(Json.write(push["open"][0])).obj().toMutableMap()
        val body = LinkedHashMap(h["body"].obj())
        body["created_at"] = body["created_at"].l() + 1
        h["body"] = body
        throwsCode("bad_signature") { verifyPushHint(Json.write(h), logL(), nowP, PushVerifier.CLIENT) }
    }
    check("acks round trip") {
        val hint = verifyPushHint(Json.write(push["open"][0]), logL(), nowP, PushVerifier.CLIENT)
        eq(parsePushAck(pushAckMessage(listOf(hint.ackJson()))), listOf(hint.ackJson()))
    }
    check("schedule from the signed created_at, and the 15 s guard") {
        for ((vec, sent) in listOf(push["open_g75"] to false, push["open_g75001"] to true)) {
            val hint = verifyPushHint(Json.write(vec), logL(), vec["body"]["created_at"].l().toULong(), PushVerifier.CLIENT)
            val mobile = PushRecipient(DeviceKind.MOBILE, false, false)
            val stages = pushStages(hint.createdAt(), mobile)
            eq(stages, listOf(PushStageDue(PushStage.MOBILE, hint.createdAt() + 60000uL, true)))
            eq(pushSendNow(PushStage.MOBILE, stages[0].due, stages[0].due, hint.expiresAt(), false, false), sent)
            eq(pushGuard(hint.expiresAt()), hint.expiresAt() - 15000uL)
        }
        val created = push["open"][0]["body"]["created_at"].l().toULong()
        val expires = push["open"][0]["body"]["expires_at"].l().toULong()
        val desktop = PushRecipient(DeviceKind.DESKTOP, false, false)
        eq(pushStages(created, desktop), listOf(PushStageDue(PushStage.DESKTOP_OS, created, true)))
        eq(pushSendNow(PushStage.MOBILE, created + 60000uL, created + 60000uL, expires, false, true), false)
        eq(pushNextDue(created, expires, desktop, listOf(PushStage.DESKTOP_OS), created), null)
    }

    val pairing = load("r9-vectors-pairing")
    check("verifyCommit host_trust_gen (r9-vectors-pairing)") {
        for (c in pairing["verify_commit"]["valid"].arr()) {
            eq(verifyCommitHostTrustGen(c["raw"].s()), c["host_trust_gen"].l().toULong(), c["case"].s())
        }
        for (c in pairing["verify_commit"]["invalid"].arr()) {
            try {
                verifyCommitHostTrustGen(c["raw"].s())
                throw AssertionError("${c["case"].s()} was accepted")
            } catch (e: AtemException.Invalid) {
            }
        }
    }

    // ------------------------------------------------------------- framing
    // The prompt framing (delegated host-work design III.2) over
    // designs/protocol/fixtures/host-work/: the escaping and the marker
    // check, the Unicode version they are pinned to, the preflight size check
    // and (a test-vectors build only) the rendering, byte for byte, the
    // host-result header's included (framing-host-result-v1.json).
    fun loadWork(name: String) = Json.parse(File(File(dir, "host-work"), "$name.json").readText())
    val framing = loadWork("prompt-framing-v1")
    val framingSize = loadWork("framing-size-v1")
    val framingHost = loadWork("framing-host-result-v1")
    fun snapshot(kind: String, id: String, version: Long, text: String): Map<String, Any?> =
        linkedMapOf("kind" to kind, "id" to id, "version" to version, "digest" to sha256Hex(text), "text" to text)
    // framingCheckedLen of a text, an optional mark (a host-work MarkTask
    // object) and snapshots (host-work ContextSnapshot objects): the complete
    // inputs.
    fun checkedLen(text: String, mark: Any?, context: List<Any?>): Long =
        framingCheckedLen(text, mark?.let { Json.write(it) }, Json.write(context)).toLong()

    check("framing: Unicode version, escape cases, marker check (III.2)") {
        eq(framingUnicodeVersion(), framing["unicode_version"].s(), "Unicode version")
        eq(framing["unicode_version"].s(), "18.0.0")
        val cases = framing["escape"].arr()
        eq(cases.size, 57)
        for (c in cases) {
            val name = c["name"].s()
            val r = framingEscape(c["text"].s())
            eq(r.escaped, c["escaped"].s(), name)
            eq(r.barsAdded.toLong(), c["bars_added"].l(), name)
            // The marker check on each line (after the bars it already starts
            // with) agrees with where the escaping put its bars.
            val folding = c["text"].s()
                .split('\n', '\r', '\u000B', '\u000C', '\u0085', '\u2028', '\u2029')
                .count { framingFoldsToMarker(it.trimStart('|')) }
            eq(folding.toLong(), c["bars_added"].l(), "$name: lines that fold")
        }
        for (line in listOf("[atem]", "  [ATEM x", "[\u0410\u0422\u0415\u041c]", "[a\ufe0ftem]")) eq(framingFoldsToMarker(line), true, line)
        for (line in listOf("", "x[atem]", "[ atem]", "|[atem]", "[atom]")) eq(framingFoldsToMarker(line), false, line)
    }
    check("framing: rendered prompts byte for byte, tags from their bits (vectors only)") {
        val tag = framing["tag"].s()
        val bits = tagBitsOf(tag)
        val prompts = framing["prompts"].arr()
        eq(prompts.size, 12)
        for (p in prompts) {
            val name = p["name"].s()
            val rendered = framingRenderForVectors(Json.write(p["input"]), bits)
            eq(rendered, p["rendered"].s(), name)
            eq(utf8(rendered).size.toLong(), p["bytes"].l(), "$name: bytes")
        }
        // Every tag of the vectors renders the prompt with that tag, on Atem's
        // own lines only (the sender's text is not touched, even where it
        // holds the vectors' tag).
        val first = prompts[0]
        val old = "[atem $tag] "
        for (t in framing["tags"].arr()) {
            val fresh = "[atem ${t["tag"].s()}] "
            val expected = first["rendered"].s().split('\n').joinToString("\n") { line ->
                if (line.startsWith(old)) fresh + line.removePrefix(old) else line
            }
            eq(framingRenderForVectors(Json.write(first["input"]), t["bits"].s().toULong(16)), expected, t["bits"].s())
        }
        // What the core refuses, and what is no input, is refused: a snapshot
        // whose text doesn't match its digest is never rendered.
        val input = prompts[2]["input"].obj()
        framingRenderForVectors(Json.write(input), 1uL)
        val firstContext = LinkedHashMap(input["context"].arr()[0].obj())
        firstContext["text"] = "not what the digest says"
        val tampered = LinkedHashMap(input)
        tampered["context"] = listOf(firstContext)
        throwsCode("malformed") { framingRenderForVectors(Json.write(tampered), 1uL) }
        val headless = LinkedHashMap(input)
        headless.remove("header")
        throwsCode("malformed") { framingRenderForVectors(Json.write(headless), 1uL) }
    }
    check("framing: the host-result header's prompts byte for byte, its refusals and its size (vectors only)") {
        // Another host's reply names that host and no session; the file's
        // tag, rule line and Unicode version are prompt-framing-v1.json's.
        for (key in listOf("tag", "rule", "unicode_version")) eq(framingHost[key], framing[key], key)
        val tag = framingHost["tag"].s()
        val bits = tagBitsOf(tag)
        val prompts = framingHost["prompts"].arr()
        eq(prompts.size, 4)
        fun outer(rendered: String): Long {
            val lines = rendered.split('\n')
            return (utf8(lines.first()).size + 1 + utf8(lines.last()).size + 1).toLong()
        }
        for (p in prompts) {
            val name = p["name"].s()
            val h = p["input"]["header"]
            eq(h["kind"], "host_result", name)
            eq(h.obj().containsKey("session"), false, "$name: no session")
            val rendered = framingRenderForVectors(Json.write(p["input"]), bits)
            eq(rendered, p["rendered"].s(), name)
            eq(utf8(rendered).size.toLong(), p["bytes"].l(), "$name: bytes")
            // The agreed first line, from the input's own verified fields.
            val first = framingHost["first_line"].s()
                .replace("<task_id>", h["task_id"].s())
                .replace("host:<host_id>", h["sender"].s())
            eq(rendered.split('\n').first(), "[atem $tag] $first", "$name: first line")
        }
        // What is never rendered: a host result naming a session, a sender
        // that isn't a host principal, and anything but another host's reply
        // as the runtime delivers it (a context read back, a closing line,
        // a mark, a screenshot).
        val refused = framingHost["refused"].arr()
        eq(refused.size, 12)
        for (r in refused) throwsCode(r["code"].s()) { framingRenderForVectors(Json.write(r["input"]), bits) }
        // The longest first and last lines are within the worst case the
        // size checks count, which is prompt-framing-v1.json's: the bound
        // doesn't move.
        val size = framingHost["size"]
        eq(size["worst_case_lines"].l(), framing["size"]["worst_case_lines"].l(), "the worst case")
        eq(prompts.maxOf { outer(it["rendered"].s()) }, size["longest_host_result_lines"].l(), "the longest lines")
        eq(size["longest_host_result_lines"].l() < size["worst_case_lines"].l(), true, "within the worst case")
    }
    check("framing: the size section (typical, worst, worst with a mark, at the bound)") {
        val size = framing["size"]
        fun vault(id: String, version: Long, n: Int) = snapshot("vault", id, version, "c".repeat(n))
        // A typical task: 5,120 bytes of context, a 1,024-byte prompt.
        eq(checkedLen("t".repeat(1024), null, listOf(vault("api-contract", 3L, 5120))) - 1024 - 5120, size["typical"]["checked_atem_bytes"].l(), "typical")
        // The worst: eight 1,000-byte contexts with 128-byte ids and 16-digit
        // versions, a 1,000-byte prompt.
        val worst = (0 until 8).map { i -> snapshot("memory", "$i" + "m".repeat(127), 9007199254740991L, "c".repeat(1000)) }
        val text = "t".repeat(1000)
        eq(checkedLen(text, null, worst) - 1000 - 8 * 1000, size["worst"]["checked_atem_bytes"].l(), "worst")
        // The same with a mark (the vectors' own, with a 128-byte mark id).
        val withMark = framing["prompts"].arr().first { it["input"].obj().containsKey("mark") }
        val mark = LinkedHashMap(withMark["input"]["mark"].obj())
        mark["mark_id"] = "k".repeat(128)
        eq(checkedLen(text, mark, worst), size["worst_mark"]["checked_bytes"].l(), "worst with a mark")
        // At the bound: one byte more is over it.
        val n = size["at_bound"]["context_bytes"].l().toInt()
        fun at(k: Int) = checkedLen("x", null, listOf(snapshot("vault", "c", 1L, "y".repeat(k))))
        val bound = framingSize["max_prompt_bytes"].l()
        eq(at(n), size["at_bound"]["checked_len"].l(), "at the bound")
        eq(at(n), bound, "exactly the bound")
        eq(at(n + 1), bound + 1, "one byte over")
    }
    check("framing: every framing-size-v1 case with its complete inputs") {
        eq(framingSize["max_prompt_bytes"].l(), 32768L)
        eq(framingSize["attachment_reserve"].l(), 4096L)
        val cases = framingSize["cases"].arr()
        if (cases.size < 10) throw AssertionError("only ${cases.size} cases")
        for (c in cases) eq(checkedLen(c["text"].s(), c["mark"], c["context"].arr()), c["checked_len"].l(), c["name"].s())
        // What the preflight takes is exactly the host-work shapes: anything
        // else is refused, never read loosely.
        val okContext = Json.write(listOf(snapshot("vault", "a", 1L, "x")))
        framingCheckedLen("t", null, "[]")
        framingCheckedLen("t", null, okContext)
        val dup = okContext.replace("\"id\":\"a\"", "\"id\":\"a\",\"id\":\"b\"")
        val float = okContext.replace("\"version\":1", "\"version\":1.5")
        if (dup == okContext || float == okContext) throw AssertionError("the refusal inputs changed nothing")
        throwsCode("not_strict_json") { framingCheckedLen("t", null, "[") }
        throwsCode("not_strict_json") { framingCheckedLen("t", null, dup) }
        throwsCode("not_strict_json") { framingCheckedLen("t", null, float) }
        for (context in listOf(
            "{}",
            "null",
            """[{"kind":"vault","id":"a","version":1,"digest":"d"}]""",
            """[{"kind":"notes","id":"a","version":1,"digest":"d","text":"x"}]""",
        )) {
            throwsCode("malformed") { framingCheckedLen("t", null, context) }
        }
        for (mark in listOf("null", "{}", "[]", """{"mark_id":"m"}""")) {
            throwsCode("malformed") { framingCheckedLen("t", mark, "[]") }
        }
    }

    // ----------------------------------------------------------- host work
    // A task's result_id (host-work-v1 §11.5) over
    // designs/protocol/fixtures/host-work/requests-v1.json: the known answers
    // (`result_ids`) and an app's own reply check on each `answers` case (a
    // reply answers its reply_query only with the asked task's result_id; no
    // reply yet always does). The connection applies the same check to every
    // result it reads.
    val requests = loadWork("requests-v1")
    check("host work: result_id known answers and the reply check (§11.5)") {
        val known = requests["result_ids"].arr()
        eq(known.size, 2)
        for (c in known) eq(hostWorkResultId(c["task_id"].s()), c["result_id"].s(), c["name"].s())
        val replies = requests["answers"].arr().filter {
            it["result"]["result"]["kind"] == "reply" && it["request"]["data"]["op"] == "reply_query"
        }
        eq(replies.size, 7)
        for (c in replies) {
            val reply = c["result"]["result"]["reply"]
            val ok = reply == null || reply["result_id"].s() == hostWorkResultId(c["request"]["data"]["task_id"].s())
            eq(ok, c["answers"] as Boolean, c["name"].s())
        }
    }
    // Every request case read as the core reads it (what sendJson seals).
    // And every answers case correlated as the connection correlates a
    // result it reads.
    check("host work: request vectors and result correlation") {
        val cases = requests["cases"].arr()
        for (c in cases) {
            val text = if (c.obj().containsKey("raw")) c["raw"].s() else Json.write(c["message"])
            eq(hostWorkRequestValid(text), c["valid"] as Boolean, c["name"].s())
        }
        for (name in listOf("enqueue_to_a_group", "enqueue_with_a_mark", "approved_profile_launch_workspace_id", "approved_profile_launch_workspace_path", "approved_profile_launch_workspace_create", "workspace_list", "workspace_browse_root", "workspace_delete", "agent_options", "launch_report", "launch_sign_in_code", "launch_with_auth_none", "launch_with_auth_and_model")) {
            eq(cases.any { it["name"] == name && it["valid"] == true }, true, name)
        }
        // A launch without its workspace isn't sealed any more (host.workspaces).
        for (name in listOf("approved_profile_launch_without_workspace", "launch_without_workspace_is_refused")) {
            eq(cases.any { it["name"] == name && it["valid"] == false }, true, name)
        }
        eq(hostWorkRequestValid("not json"), false)
        val answers = requests["answers"].arr()
        eq(answers.size, 61)
        for (c in answers) {
            eq(hostWorkResultAnswers(Json.write(c["request"]), Json.write(c["result"])), c["answers"] as Boolean, c["name"].s())
        }
        // Read as strictly as the connection reads a record: a duplicate key
        // (here a wrong `re` before the right one) is no result.
        val answering = answers.first { it["answers"] == true }
        val doubled = "{\"re\":\"99999999-9999-4999-8999-999999999999\"," + Json.write(answering["result"]).substring(1)
        eq(hostWorkResultAnswers(Json.write(answering["request"]), doubled), false, "a duplicate key")
    }

    // A reply_query of a task (host-work-v1 §4 "Reply"): the request reads
    // and its UUID v5, uppercase, version 3 and variant forms don't; no reply
    // yet and a reply in each state answer it, each with the task's own
    // result_id; another task's reply, the same reply to a work_query and a
    // task's status to the reply_query answer nothing.
    check("host work: a task's replies answer its reply_query (§4)") {
        fun named(list: String, name: String) =
            requests[list].arr().firstOrNull { it["name"] == name } ?: throw AssertionError("$name missing")
        for ((name, valid) in listOf(
            "reply_query" to true,
            "reply_query_task_id_version_5" to false,
            "reply_query_task_id_upper_case" to false,
            "reply_query_task_id_version_3" to false,
            "reply_query_task_id_variant" to false,
        )) {
            eq(named("cases", name)["valid"], valid, name)
            eq(hostWorkRequestValid(Json.write(named("cases", name)["message"])), valid, name)
        }
        val task = named("cases", "reply_query")["message"]["data"]["task_id"].s()
        for ((name, state) in listOf(
            "null_reply_answers" to null,
            "reply_publishing_answers_its_task" to "publishing",
            "reply_submitted_answers_its_task" to "submitted",
            "reply_refused_answers_its_task" to "refused",
            "reply_dropped_answers_its_task" to "submitted",
        )) {
            val c = named("answers", name)
            eq(c["request"]["data"]["op"], "reply_query", name)
            eq(c["request"]["data"]["task_id"], task, name)
            val reply = c["result"]["result"]["reply"]
            if (state == null) {
                eq(reply, null, name)
            } else {
                eq(reply["state"], state, name)
                eq(reply["result_id"], hostWorkResultId(task), name)
            }
            eq(hostWorkResultAnswers(Json.write(c["request"]), Json.write(c["result"])), true, name)
        }
        eq(named("answers", "reply_dropped_answers_its_task")["result"]["result"]["reply"]["dropped"], true)
        for (name in listOf(
            "reply_for_another_task_does_not_answer",
            "a_reply_does_not_answer_a_work_query",
            "an_item_does_not_answer_a_reply_query",
        )) {
            val c = named("answers", name)
            eq(c["request"]["data"]["task_id"], task, name)
            eq(hostWorkResultAnswers(Json.write(c["request"]), Json.write(c["result"])), false, name)
        }
    }

    // Every reply result of the vectors (results, host-work-v1 §4 "Reply")
    // through hostWorkResultAnswers, as the answer to the reply_query of the
    // task (reply_query, whose id and host every
    // result names): as written, a case answers exactly when it is valid and
    // its result_id is the task's (reply_submitted's and
    // reply_dropped's name no task, so they don't); moved to the
    // task's result_id (each case whose own is a lowercase UUID v5: not the two
    // about the id's form), exactly when it is valid.
    check("host work: reply results read as the core reads them (§4)") {
        val request = requests["cases"].arr().first { it["name"] == "reply_query" }["message"]
        val derived = hostWorkResultId(request["data"]["task_id"].s())
        val replies = requests["results"].arr().filter { it["result"]["result"]["kind"] == "reply" }
        eq(replies.size, 13)
        val lowercaseV5 = Regex("[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
        var moved = 0
        for (c in replies) {
            val valid = c["valid"] as Boolean
            val id = c["result"]["result"]["reply"]["result_id"].s()
            eq(hostWorkResultAnswers(Json.write(request), Json.write(c["result"])), valid && id == derived, c["name"].s())
            if (lowercaseV5.matches(id)) {
                val text = Json.write(c["result"]).replace("\"result_id\":\"$id\"", "\"result_id\":\"$derived\"")
                eq(text.contains("\"result_id\":\"$derived\""), true, c["name"].s())
                eq(hostWorkResultAnswers(Json.write(request), text), valid, "${c["name"].s()}: as the task's")
                moved++
            }
        }
        eq(moved, 11)
    }

    // Every item result of the vectors (results,
    // designs/messages-and-tasks.md §4.2) through hostWorkResultAnswers, as
    // the answer to the work_query of its own task (work_query, whose id and
    // host every result names, with the item's id): it answers exactly when
    // it is valid.
    check("host work: item results read as the core reads them") {
        val query = Json.write(requests["cases"].arr().first { it["name"] == "work_query" }["message"])
        eq(hostWorkRequestValid(query), true, "work_query")
        val asked = "\"task_id\":\"22222222-2222-4222-8222-222222222222\""
        eq(query.contains(asked), true, "work_query's task")
        val results = requests["results"].arr().filter { it["result"]["result"]["kind"] == "item" }
        eq(results.size, 12)
        for (c in results) {
            val request = query.replace(asked, "\"task_id\":\"${c["result"]["result"]["item"]["id"].s()}\"")
            eq(hostWorkResultAnswers(request, Json.write(c["result"])), c["valid"] as Boolean, c["name"].s())
        }
    }

    // Every workspaces, browse, workspace_deleted, launch and launch_report
    // result of the vectors (results; host.workspaces, host.agent_options)
    // through hostWorkResultAnswers, as the answer to its request
    // (workspace_list, workspace_browse_subdirectory, workspace_delete,
    // recover_launch and launch_report, whose id, host, directory, workspace
    // and launch every result of that kind names): it answers exactly when it
    // is valid. A launch's refusal is a string: settings_args (the agent's
    // arguments passing --settings, in every mode) apart from settings_key (a
    // key found in settings), and codex_args (Codex's arguments that would
    // take a credentials launch past the key proxy).
    check("host work: workspace results read as the core reads them (host.workspaces)") {
        for ((kind, name, count) in listOf(
            Triple("workspaces", "workspace_list", 78),
            Triple("browse", "workspace_browse_subdirectory", 45),
            Triple("workspace_deleted", "workspace_delete", 6),
            Triple("launch", "recover_launch", 22),
            Triple("launch_report", "launch_report", 79),
        )) {
            val request = requests["cases"].arr().first { it["name"] == name }["message"]
            eq(hostWorkRequestValid(Json.write(request)), true, name)
            val results = requests["results"].arr().filter { it["result"]["result"]["kind"] == kind }
            eq(results.size, count, kind)
            eq(results.any { it["valid"] == true }, true, "$kind: a valid result")
            for (c in results) {
                eq(hostWorkResultAnswers(Json.write(request), Json.write(c["result"])), c["valid"] as Boolean, c["name"].s())
            }
        }
        val refused = requests["results"].arr()
            .filter { it["valid"] == true && it["result"]["result"]["kind"] == "launch_report" && it["result"]["result"]["report"]["refusal"] == "settings_args" }
            .map { listOf(it["result"]["result"]["report"]["auth"]["mode"].s(), it["result"]["result"]["report"]["auth"]["check"].s()) }
        eq(
            refused,
            listOf(listOf("oauth", "refused"), listOf("credentials", "refused"), listOf("none", "refused"), listOf("env", "refused")),
            "settings_args",
        )
    }

    // work_interrupt's rollback (host.interrupt_rollback; owner decision
    // 2026-12-15, for Astation's agreement) and every gate case: whether a
    // host whose welcome lists `features` takes the named request, as
    // sendJson checks it before sealing (its op's feature, and each gated
    // form's own: rollback needs host.interrupt_rollback beside
    // host.work). hostWorkInterruptRollbackAllowed holds only with both
    // listed.
    check("host work: the gates, work_interrupt's rollback among them") {
        val cases = requests["cases"].arr()
        fun named(name: String) = cases.first { it["name"] == name }
        eq(named("work_interrupt_with_rollback")["valid"], true, "work_interrupt_with_rollback")
        for (name in listOf("work_interrupt_rollback_of_itself", "work_interrupt_rollback_task_id_must_be_uuid_v4", "work_interrupt_rollback_unknown_field", "work_interrupt_rollback_null")) {
            eq(named(name)["valid"], false, name)
        }
        val gates = requests["gates"].arr()
        eq(gates.size, 8)
        for (g in gates) {
            val features = g["features"].arr().map { it.s() }
            eq(hostWorkRequestAvailable(Json.write(named(g["request"].s())["message"]), features), g["available"] as Boolean, g["name"].s())
        }
        eq(hostWorkRequestAvailable("not json", listOf("host.work")), false, "not json")
        eq(hostWorkInterruptRollbackAllowed(listOf("host.work", "host.interrupt_rollback")), true, "both features")
        eq(hostWorkInterruptRollbackAllowed(listOf("host.work")), false, "host.work alone")
        eq(hostWorkInterruptRollbackAllowed(listOf("host.interrupt_rollback")), false, "host.interrupt_rollback alone")
        eq(hostWorkInterruptRollbackAllowed(listOf()), false, "none")
    }

    // A work_interrupt refused for its rollback part (host-work-v1 §11.2;
    // agreed with Astation, #120 7808168877): each rollback_refusals case's
    // verdict is hostWorkRollbackRefused's (the stop alone would be served),
    // and the host's own reasons are hostWorkRollbackRefusalTexts' after its
    // prefix.
    check("host work: rollback refusals") {
        val refusals = requests["rollback_refusals"].arr()
        eq(refusals.size, 9)
        for (c in refusals) {
            eq(hostWorkRollbackRefused(c["detail"].s()), c["rollback_refused"] as Boolean, c["name"].s())
        }
        val texts = hostWorkRollbackRefusalTexts()
        fun detail(name: String) = refusals.first { it["name"] == name }["detail"].s()
        eq(detail("rollback_of_a_rollback"), texts.prefix + texts.rollbackOfARollback, "rollback_of_a_rollback")
        eq(detail("already_rolled_back"), texts.prefix + texts.alreadyRolledBack, "already_rolled_back")
    }

    // ----------------------------------------------------------------- items
    // Items of v0.20.0 (designs/messages-and-tasks.md) over
    // designs/protocol/fixtures/host-work/items-v1.json: a message or a
    // task, its eight statuses and their reasons, an item's status and an
    // activity entry as an app reads them, addresses, a channel request's
    // target, and the eight requests (work_resume, work_done, work_cancel,
    // work_query, message_publish, message_query, work_interrupt and
    // activity_list) with their results and activity_changed. A refused value
    // is `malformed` with the core's reason (the vectors' `why`) as its
    // detail.
    val items = loadWork("items-v1")
    fun refusedFor(why: String, what: String, f: () -> Unit) {
        try {
            f()
        } catch (e: AtemException) {
            if (e.codeOf() == "malformed" && e.detailOf() == why) return
            throw AssertionError("$what: expected malformed/$why, got ${e.codeOf()}/${e.detailOf()}")
        }
        throw AssertionError("$what: expected malformed/$why, nothing thrown")
    }
    // What was read, written again as the vectors write it.
    fun reasonObject(r: ItemReason): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        out["name"] = r.kind.name.lowercase()
        r.host?.let { out["host"] = it }
        val k = r.k
        val n = r.n
        if (k != null && n != null) {
            out["k"] = k.toLong()
            out["n"] = n.toLong()
        }
        if (r.sessions.isNotEmpty()) out["sessions"] = r.sessions
        r.turnOver?.let { out["turn_over"] = it }
        return out
    }
    fun itemObject(i: ItemInfo): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        out["id"] = i.id
        out["kind"] = i.kind.name.lowercase()
        out["status"] = itemStatusInfo(i.status).name
        out["n"] = i.n.toLong()
        out["at"] = i.at.toLong()
        i.reason?.let { out["reason"] = it.text }
        i.content?.let { content ->
            out["text"] = content.text
            out["context"] = content.context.map { Json.parse(it) }
            content.fromSession?.let { out["from_session"] = it }
        }
        return out
    }
    fun entryObject(e: ActivityEntry): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        out["seq"] = e.seq.toLong()
        out["id"] = e.id
        out["kind"] = e.kind.name.lowercase()
        out["status"] = itemStatusInfo(e.status).name
        out["n"] = e.n.toLong()
        out["created_at"] = e.createdAt.toLong()
        out["changed_at"] = e.changedAt.toLong()
        e.groupId?.let { out["group_id"] = it }
        e.scheduleId?.let { out["schedule_id"] = it }
        val from = LinkedHashMap<String, Any?>()
        from["sender"] = e.from.sender
        e.from.session?.let { from["session"] = it }
        out["from"] = from
        val to = LinkedHashMap<String, Any?>()
        when (val target = e.to) {
            is ActivityTo.Astation -> to["astation"] = true
            is ActivityTo.Host -> {
                to["host_id"] = target.hostId
                if (target.sessions.isNotEmpty()) to["sessions"] = target.sessions
            }
        }
        out["to"] = to
        e.reason?.let { out["reason"] = it.text }
        return out
    }
    // The builder call for a `target` object's members; null for one the
    // builders' arguments can't express (a member of another type or one
    // they don't have, both forms or neither).
    fun targetBuilder(target: Any?): (() -> String)? {
        if (target !is Map<*, *>) return null
        val t = target.obj()
        val known = listOf("account_id", "atem_device_id", "host_trust_gen", "session_id", "process_gen", "group_id", "repo", "session")
        if (t.keys.any { !known.contains(it) }) return null
        fun text(k: String) = t[k] as? String
        val account = text("account_id") ?: return null
        val device = text("atem_device_id") ?: return null
        val generation = (t["host_trust_gen"] as? Long)?.takeIf { it >= 0 }?.toULong() ?: return null
        val aimed = listOf("session_id", "process_gen", "group_id", "repo", "session").filter { t.containsKey(it) }
        if (t.containsKey("session_id") || t.containsKey("process_gen")) {
            val sessionId = text("session_id") ?: return null
            val processGen = text("process_gen") ?: return null
            if (aimed.size != 2) return null
            return { itemTargetSession(account, device, generation, sessionId, processGen) }
        }
        val group = text("group_id") ?: return null
        if (aimed.any { text(it) == null }) return null
        return { itemTargetGroup(account, device, generation, group, text("repo"), text("session")) }
    }
    check("items: every status and reason reads as the vectors say (§5, §6)") {
        val statuses = items["statuses"].arr()
        eq(statuses.size, 8)
        for (c in statuses) {
            val status = itemStatusRead(c["status"].s())!!
            val info = itemStatusInfo(status)
            val finished = mapOf("finished_message" to itemFinished(ItemKind.MESSAGE, status), "finished_task" to itemFinished(ItemKind.TASK, status))
            eq(mapOf("status" to info.name, "receipt" to info.inReceipt, "message" to info.message, "task" to info.task) + finished, c, c["status"].s())
        }
        for (name in listOf("", "Sent", "done", "failed")) eq(itemStatusRead(name), null, name)
        val reasons = items["reasons"].arr()
        eq(reasons.size, 28)
        for (c in reasons) {
            val reason = itemReasonRead(itemStatusRead(c["status"].s())!!, c["text"].s())!!
            eq(reason.text, c["text"])
            eq(reasonObject(reason), c["reason"], c["text"].s())
        }
        // A text the table doesn't hold beside that status keeps its text.
        val unknown = items["reasons_unknown"].arr()
        eq(unknown.size, 30)
        for (c in unknown) {
            val reason = itemReasonRead(itemStatusRead(c["status"].s())!!, c["text"].s())!!
            eq(reason, ItemReason(c["text"].s(), ItemReasonKind.UNKNOWN, null, null, null, listOf(), null), c["text"].s())
        }
        val refused = items["reasons_refused"].arr()
        eq(refused.size, 10)
        for (c in refused) {
            for (s in statuses) {
                eq(itemReasonRead(itemStatusRead(s["status"].s())!!, c["text"].s()), null, "${c["name"]} beside ${s["status"]}")
            }
        }
    }
    check("items: items, entries and addresses read as the vectors say; targets are built (§3, §4, §12)") {
        val read = items["items"].arr()
        eq(read.size, 26)
        for (c in read) eq(itemObject(itemRead(Json.write(c["result"]["item"]))), c["result"]["item"], c["name"].s())
        // A sending host's own status of an item it sent, before the
        // target's first receipt: sent, relayed, or a cancelled it
        // recorded, with n 0.
        val own = read.map { itemRead(Json.write(it["result"]["item"])) }.filter { it.n == 0uL }
        eq(own.size, 7)
        eq(own.map { itemStatusInfo(it.status).name }.toSortedSet().toList(), listOf("cancelled", "relayed", "sent"))
        val refused = items["items_refused"].arr()
        eq(refused.size, 47)
        for (c in refused) refusedFor(c["why"].s(), c["name"].s()) { itemRead(Json.write(c["result"]["item"])) }
        throwsCode("not_strict_json") { itemRead("{\"n\":1,\"n\":2}") }
        // Of two statuses of one item on one host, the higher counter is kept.
        eq(itemReplaces(2uL, 1uL), true)
        eq(itemReplaces(1uL, 1uL), false)
        eq(itemReplaces(1uL, 2uL), false)
        val entries = items["entries"].arr()
        eq(entries.size, 12)
        for (c in entries) eq(entryObject(activityEntryRead(Json.write(c["entry"]))), c["entry"], c["name"].s())
        val entriesRefused = items["entries_refused"].arr()
        eq(entriesRefused.size, 44)
        for (c in entriesRefused) refusedFor(c["why"].s(), c["name"].s()) { activityEntryRead(Json.write(c["entry"])) }
        val addresses = items["addresses"].arr()
        eq(addresses.size, 15)
        for (c in addresses) {
            val text = c["text"].s()
            val address = itemAddressParse(text)
            if (c["astation"] == true) {
                eq(address, ItemAddress.Astation, text)
                continue
            }
            val parts = c.obj()
            val want = ItemAddress.Group(c["group"].s(), parts["host"] as String?, parts["repo"] as String?, parts["session"] as String?)
            eq(address, want, text)
            eq(itemAddressFormat(want.group, want.host, want.repo, want.session), text, "$text: formatted")
        }
        eq(itemAddressParse("Astation"), ItemAddress.Astation, "the word in any case")
        val addressesRefused = items["addresses_refused"].arr()
        eq(addressesRefused.size, 27)
        for (c in addressesRefused) refusedFor(c["why"].s(), c["text"].s()) { itemAddressParse(c["text"].s()) }
        refusedFor("host", "a repo part with no host part") { itemAddressFormat("atem", null, "atem", null) }
        refusedFor("group", "the word is no group") { itemAddressFormat("astation", null, null, null) }
        val targets = items["targets"].arr()
        eq(targets.size, 6)
        for (c in targets) eq(targetBuilder(c["target"])!!(), canonicalJson(Json.write(c["target"])), c["name"].s())
        // The refused targets the builders' arguments can express, each with
        // its reason; the others can't be asked of a builder at all.
        val targetsRefused = items["targets_refused"].arr()
        eq(targetsRefused.size, 22)
        val built = ArrayList<String>()
        for (c in targetsRefused) {
            val build = targetBuilder(c["target"]) ?: continue
            refusedFor(c["why"].s(), c["name"].s()) { build() }
            built.add(c["name"].s())
        }
        eq(built.size, 10, "the refused targets a builder is asked for: $built")
    }
    // A `work_interrupt` that carries a `rollback`: it needs
    // `host.interrupt_rollback` beside its feature, and a gate names it
    // with `rollback: true`.
    fun asksRollback(c: Any?) = c["message"]["data"].obj().containsKey("rollback")
    check("items: the eight requests, their results and activity_changed (§4.2, §9, §12)") {
        fun session(data: Any?) = Json.write(mapOf("type" to "session", "data" to data))
        val asked = items["requests"].arr()
        eq(asked.size, 13)
        for (c in asked) {
            val message = Json.write(c["message"])
            itemRequestCheck(message)
            eq(itemRequestAvailable(message, listOf(c["feature"].s())), !asksRollback(c), "${c["name"]}: its feature")
            eq(itemRequestAvailable(message, listOf(c["feature"].s(), "host.interrupt_rollback")), true, "${c["name"]}: its feature and a rollback's")
            eq(itemRequestAvailable(message, listOf()), false, "${c["name"]}: no feature")
        }
        val askedRefused = items["requests_refused"].arr()
        eq(askedRefused.size, 47)
        for (c in askedRefused) {
            val message = Json.write(c["message"])
            refusedFor(c["why"].s(), c["name"].s()) { itemRequestCheck(message) }
            eq(itemRequestAvailable(message, listOf("host.work", "host.activity")), false, c["name"].s())
        }
        val gates = items["gates"].arr()
        eq(gates.size, 20)
        for (g in gates) {
            val rollback = g.obj()["rollback"] == true
            val request = asked.first { it["message"]["data"]["op"] == g["request"] && asksRollback(it) == rollback }
            eq(itemRequestAvailable(Json.write(request["message"]), g["features"].arr().map { it.s() }), g["available"] as Boolean, Json.write(g))
        }
        throwsCode("not_strict_json") { itemRequestCheck("not json") }
        refusedFor("not a session message", "a request's data alone") { itemRequestCheck(Json.write(asked[0]["message"]["data"])) }
        // A result as the Family event carries it: the whole session message.
        val results = items["results"].arr()
        eq(results.size, 18)
        for (c in results) {
            val data = c["result"]
            val read = itemResultRead(session(data))
            eq(read.id, data["id"], c["name"].s())
            eq(read.re, data["re"], c["name"].s())
            val body = LinkedHashMap<String, Any?>()
            when (val result = read.result) {
                is ItemResult.Item -> {
                    body["kind"] = "item"
                    body["item"] = itemObject(result.item)
                }
                is ItemResult.Activity -> {
                    body["kind"] = "activity"
                    body["entries"] = result.page.entries.map { entryObject(it) }
                    body["next"] = result.page.next.toLong()
                    body["more"] = result.page.more
                }
                // The schedules' are in schedules-v1.json.
                else -> throw AssertionError("${c["name"]}: no item's result")
            }
            eq(body, data["result"], c["name"].s())
            refusedFor("not a session message", c["name"].s()) { itemResultRead(Json.write(data)) }
        }
        val resultsRefused = items["results_refused"].arr()
        eq(resultsRefused.size, 19)
        for (c in resultsRefused) refusedFor(c["why"].s(), c["name"].s()) { itemResultRead(session(c["result"])) }
        val answers = items["answers"].arr()
        eq(answers.size, 48)
        for (c in answers) eq(itemResultAnswers(Json.write(c["request"]), session(c["result"])), c["answers"] as Boolean, c["name"].s())
        val changes = items["activity_changed"].arr()
        eq(changes.size, 3)
        for (c in changes) {
            val changed = activityChangedRead(Json.write(c["message"]))
            eq(changed.id, c["message"]["data"]["id"], c["name"].s())
            eq(entryObject(changed.entry), c["message"]["data"]["entry"], c["name"].s())
        }
        val changesRefused = items["activity_changed_refused"].arr()
        eq(changesRefused.size, 8)
        for (c in changesRefused) refusedFor(c["why"].s(), c["name"].s()) { activityChangedRead(Json.write(c["message"])) }
        // The typed sends: a connection that isn't attached refuses each
        // (`request`); the bindings' Rust tests send them to a host.
        val conn = ClientConnection("host-a", ClientIdentity(PrincipalKind.NATIVE, "dev-phone", "dev-phone/auth", null), null)
        val task = asked[0]["message"]["data"]["task_id"].s()
        val decision = asked[0]["message"]["data"]["request_id"].s()
        throwsCode("request") { conn.sendWorkResume(task, decision, 1000uL) }
        throwsCode("request") { conn.sendWorkDone(task, decision, 1000uL) }
        throwsCode("request") { conn.sendActivityList(null, 0uL, 1000uL) }
    }
    check("items: work_cancel, work_query, message_query and work_interrupt, answered with the one status shape (§4.2, §10)") {
        fun session(data: Any?) = Json.write(mapOf("type" to "session", "data" to data))
        // Each of the four with the feature a host lists to serve it.
        val features = mapOf("work_cancel" to "host.work", "work_query" to "host.work", "message_query" to "host.messages", "work_interrupt" to "host.work")
        val four = items["requests"].arr().filter { it["message"]["data"]["op"].s() in features }
        eq(four.size, 6)
        for (c in four) eq(c["feature"], features[c["message"]["data"]["op"].s()], c["name"].s())
        eq(four.count { it["message"]["data"]["op"] == "work_cancel" }, 2, "a cancel of a task, and one of a message")
        // An interrupt's rollback goes only to a host listing
        // host.interrupt_rollback too.
        val rollback = four.filter { asksRollback(it) }
        eq(rollback.size, 1)
        eq(rollback[0]["message"]["data"]["op"], "work_interrupt")
        val asked = Json.write(rollback[0]["message"])
        eq(itemRequestAvailable(asked, listOf("host.work", "host.interrupt_rollback")), true)
        eq(itemRequestAvailable(asked, listOf("host.work")), false)
        eq(itemRequestAvailable(asked, listOf("host.interrupt_rollback")), false)
        eq(itemRequestAvailable(asked, listOf("host.reply", "host.interrupt_rollback")), false)
        // The answers: the status of the item the request names.
        val answers = items["answers"].arr().filter { it["request"]["data"]["op"].s() in features }
        eq(answers.size, 22)
        eq(answers.count { it["answers"] == true }, 12)
        for (c in answers) {
            eq(itemResultAnswers(Json.write(c["request"]), session(c["result"])), c["answers"] as Boolean, c["name"].s())
            if (c["answers"] != true) continue
            val result = itemResultRead(session(c["result"])).result as ItemResult.Item
            val d = c["request"]["data"]
            eq(result.item.id, if (d["op"] == "message_query") d["message_id"] else d["task_id"], c["name"].s())
        }
        // A cancel names a task or a message; only a message's query brings
        // a message's content.
        val content = answers.filter { (it["result"]["result"]["item"] as? Map<*, *>)?.containsKey("text") == true }
        eq(content.map { listOf(it["request"]["data"]["op"], it["answers"]) }, listOf(listOf("message_query", true), listOf("work_cancel", false)))
        eq(answers.any { it["answers"] == true && it["request"]["data"]["op"] == "work_cancel" && it["result"]["result"]["item"]["kind"] == "message" }, true)
        // The typed sends: a connection that isn't attached refuses each
        // (`request`); the bindings' Rust tests send them to a host.
        val conn = ClientConnection("host-a", ClientIdentity(PrincipalKind.NATIVE, "dev-phone", "dev-phone/auth", null), null)
        val task = rollback[0]["message"]["data"]["task_id"].s()
        val message = four.first { it["message"]["data"]["op"] == "message_query" }["message"]["data"]["message_id"].s()
        throwsCode("request") { conn.sendWorkCancel(task, 1000uL) }
        throwsCode("request") { conn.sendWorkQuery(task, 1000uL) }
        throwsCode("request") { conn.sendMessageQuery(message, 1000uL) }
        throwsCode("request") { conn.sendWorkInterrupt(task, null, 1000uL) }
        throwsCode("request") { conn.sendWorkInterrupt(task, rollback[0]["message"]["data"]["rollback"]["task_id"].s(), 1000uL) }
    }

    // ------------------------------------------------------------- schedules
    // Schedules (designs/messages-and-tasks.md §16) over
    // designs/protocol/fixtures/host-work/schedules-v1.json: a schedule and
    // its runs as an app reads them, the four requests (schedule_list,
    // schedule_get, schedule_put and schedule_act) with their results, and
    // schedule_changed. Refusals are the items'.
    val schedules = loadWork("schedules-v1")
    // What was read, written again as the vectors write it. A due run's
    // reason is its name in words.
    fun words(name: String) = name.lowercase().replace('_', ' ')
    fun dueRunObject(r: ScheduleDueRun): Map<String, Any?> = mapOf("due_at" to r.dueAt.toLong(), "reason" to words(r.reason.name))
    fun runObject(r: ScheduleRun): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        out["task_id"] = r.taskId
        out["due_at"] = r.dueAt.toLong()
        out["status"] = itemStatusInfo(r.status).name
        out["at"] = r.at.toLong()
        r.reason?.let { out["reason"] = it.text }
        r.answer?.let { out["answer"] = it }
        return out
    }
    fun scheduleObject(r: ScheduleInfo): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        out["schedule_id"] = r.scheduleId
        out["rev"] = r.rev.toLong()
        out["sender"] = r.sender
        val agent = LinkedHashMap<String, Any?>()
        agent["provider"] = r.agent.provider
        agent["cwd_label"] = r.agent.cwdLabel
        r.agent.session?.let { agent["session"] = mapOf("session_id" to it.sessionId, "process_gen" to it.processGen) }
        out["agent"] = agent
        out["text"] = r.text
        out["every_ms"] = r.everyMs.toLong()
        out["length_ms"] = r.lengthMs.toLong()
        out["run_ms"] = r.runMs.toLong()
        out["starts_at"] = r.startsAt.toLong()
        out["ends_at"] = r.endsAt.toLong()
        when (val state = r.state) {
            is ScheduleState.Active -> out["state"] = "active"
            is ScheduleState.Paused -> {
                out["state"] = "paused"
                out["reason"] = words(state.reason.name)
            }
            is ScheduleState.Ended -> {
                out["state"] = "ended"
                val by = when (val what = state.by) {
                    is ScheduleEndedBy.Time -> "time"
                    is ScheduleEndedBy.Member -> "member:${what.deviceId}"
                }
                out["ended"] = mapOf("at" to state.at.toLong(), "by" to by)
            }
        }
        out["asks_renewal"] = r.asksRenewal
        out["may_renew"] = r.mayRenew
        r.nextAt?.let { out["next_at"] = it.toLong() }
        r.waits?.let { out["waits"] = dueRunObject(it) }
        out["done"] = r.done.toLong()
        out["failed"] = r.failed.toLong()
        out["missed"] = r.missed.toLong()
        out["failures"] = r.failures.toLong()
        r.last?.let { out["last"] = runObject(it) }
        r.lastMissed?.let { out["last_missed"] = dueRunObject(it) }
        return out
    }
    check("schedules: each reads as the vectors say, and what one may hold (§16.6, §16.7)") {
        val read = schedules["schedules"].arr()
        eq(read.size, 17)
        for (c in read) eq(scheduleObject(scheduleRead(Json.write(c["schedule"]))), c["schedule"], c["name"].s())
        val refused = schedules["schedules_refused"].arr()
        eq(refused.size, 82)
        for (c in refused) refusedFor(c["why"].s(), c["name"].s()) { scheduleRead(Json.write(c["schedule"])) }
        throwsCode("not_strict_json") { scheduleRead("{\"rev\":1,\"rev\":2}") }
        val hour = 3_600_000uL
        val day = 86_400_000uL
        eq(
            scheduleLimits(),
            ScheduleLimits(
                everyMinMs = hour, everyMaxMs = 30uL * day, lengthMinMs = day, lengthMaxMs = 90uL * day, runMinMs = 60_000uL, runMaxMs = day,
                startAheadMaxMs = 30uL * day, textBytes = 17_408u, schedules = 20u,
            ),
            "limits",
        )
        for (text in listOf("Run the tests.\n\tAll of them.", "x".repeat(17_408))) eq(scheduleTextOk(text), true, text.take(20))
        for (text in listOf("", " \n", "a\rb", "x".repeat(17_409))) eq(scheduleTextOk(text), false, text.take(20))
    }
    check("schedules: the four requests (§16.5)") {
        val asked = schedules["requests"].arr()
        eq(asked.size, 13)
        for (c in asked) {
            val message = Json.write(c["message"])
            itemRequestCheck(message)
            eq(itemRequestAvailable(message, listOf(c["feature"].s())), true, c["name"].s())
        }
        val askedRefused = schedules["requests_refused"].arr()
        eq(askedRefused.size, 58)
        for (c in askedRefused) {
            val message = Json.write(c["message"])
            refusedFor(c["why"].s(), c["name"].s()) { itemRequestCheck(message) }
            eq(itemRequestAvailable(message, listOf("host.schedules")), false, c["name"].s())
        }
        val gates = schedules["gates"].arr()
        eq(gates.size, 8)
        for (g in gates) {
            val request = asked.first { it["message"]["data"]["op"] == g["request"] }
            eq(itemRequestAvailable(Json.write(request["message"]), g["features"].arr().map { it.s() }), g["available"] as Boolean, Json.write(g))
        }
        // The typed sends: a connection that isn't attached refuses each
        // (`request`); the bindings' Rust tests send them to a host.
        val conn = ClientConnection("host-a", ClientIdentity(PrincipalKind.NATIVE, "dev-phone", "dev-phone/auth", null), null)
        val put = asked.first { it["message"]["data"]["op"] == "schedule_put" }["message"]["data"]
        val id = put["schedule_id"].s()
        val requestId = put["request_id"].s()
        val timing = ScheduleTiming(put["timing"]["every_ms"].l().toULong(), put["timing"]["length_ms"].l().toULong(), put["timing"]["first_at"].l().toULong())
        val session = ScheduleSession(put["session"]["session_id"].s(), put["session"]["process_gen"].s())
        fun sendPut(rev: ULong, t: ScheduleTiming?, on: ScheduleSession?) =
            conn.sendSchedulePut(id, requestId, rev, put["text"].s(), put["run_ms"].l().toULong(), t, on, 1000uL)
        throwsCode("request") { conn.sendScheduleList(1000uL) }
        throwsCode("request") { conn.sendScheduleGet(id, 1000uL) }
        throwsCode("request") { sendPut(0uL, timing, session) }
        throwsCode("request") { sendPut(1uL, null, null) }
        for (act in ScheduleAct.entries) throwsCode("request") { conn.sendScheduleAct(id, requestId, 1uL, act, 1000uL) }
        eq(ScheduleAct.entries.map { it.name }, listOf("PAUSE", "RESUME", "RENEW", "LET_END", "END"))
    }
    check("schedules: the requests' results and schedule_changed (§16.5)") {
        fun session(data: Any?) = Json.write(mapOf("type" to "session", "data" to data))
        val results = schedules["results"].arr()
        eq(results.size, 8)
        var details = 0
        for (c in results) {
            val data = c["result"]
            val read = itemResultRead(session(data))
            eq(read.re, data["re"], c["name"].s())
            val body = LinkedHashMap<String, Any?>()
            when (val result = read.result) {
                is ItemResult.Schedules -> {
                    body["kind"] = "schedules"
                    body["schedules"] = result.schedules.map { scheduleObject(it) }
                }
                is ItemResult.Schedule -> {
                    body["kind"] = "schedule"
                    body["schedule"] = scheduleObject(result.schedule)
                    result.detail?.let { detail ->
                        details++
                        body["text"] = detail.text
                        body["runs"] = detail.runs.map { runObject(it) }
                    }
                }
                else -> throw AssertionError("${c["name"]}: no schedule's result")
            }
            eq(body, data["result"], c["name"].s())
        }
        eq(details, 2, "a get's answers")
        val resultsRefused = schedules["results_refused"].arr()
        eq(resultsRefused.size, 33)
        for (c in resultsRefused) refusedFor(c["why"].s(), c["name"].s()) { itemResultRead(session(c["result"])) }
        val answers = schedules["answers"].arr()
        eq(answers.size, 22)
        for (c in answers) eq(itemResultAnswers(Json.write(c["request"]), session(c["result"])), c["answers"] as Boolean, c["name"].s())
        val changes = schedules["schedule_changed"].arr()
        eq(changes.size, 5)
        for (c in changes) {
            val changed = scheduleChangedRead(Json.write(c["message"]))
            eq(changed.id, c["message"]["data"]["id"], c["name"].s())
            eq(scheduleObject(changed.schedule), c["message"]["data"]["schedule"], c["name"].s())
        }
        val changesRefused = schedules["schedule_changed_refused"].arr()
        eq(changesRefused.size, 7)
        for (c in changesRefused) refusedFor(c["why"].s(), c["name"].s()) { scheduleChangedRead(Json.write(c["message"])) }
    }

    // --------------------------------------------------- session descriptors
    // designs/protocol/fixtures/session/descriptors-v1.json (session-v1 §4):
    // each descriptor refused (null), or read with its optional fields as
    // the case says (model, models, signIn and lastMessage,
    // session.last_message): a value the core doesn't know reads as absent,
    // never a refused descriptor; groupId (groups.md §4) in another form
    // than a UUID v4 refuses it.
    val descriptors = Json.parse(File(File(dir, "session"), "descriptors-v1.json").readText())
    check("session descriptors: each read as the vectors say") {
        val cases = descriptors["cases"].arr()
        eq(cases.size, 56)
        for (c in cases) {
            val name = c["name"].s()
            val text = if (c.obj().containsKey("raw")) c["raw"].s() else {
                val d = LinkedHashMap(descriptors["base"].obj())
                for ((k, v) in c["set"].obj()) d[k] = v
                for (k in (c.obj()["unset"] as List<Any?>?) ?: listOf()) d.remove(k.s())
                Json.write(d)
            }
            val info = sessionDescriptorRead(text)
            if (c["valid"] != true) {
                eq(info, null, "$name: refused")
                continue
            }
            val read = c["read"]
            eq(info!!.model, read["model"], "$name: model")
            eq(info.models, read["models"], "$name: models")
            eq(info.signIn, read["sign_in"], "$name: sign_in")
            val last = info.lastMessage?.let {
                mapOf("message_id" to it.messageId, "role" to it.role, "at" to it.at.toLong(), "preview" to it.preview)
            }
            eq(last, read["last_message"], "$name: last_message")
            eq(info.groupId, read["group_id"], "$name: group_id")
        }
    }

    // --------------------------------------------------------- files in chat
    // designs/protocol/fixtures/session/files-v1.json (session-v1 §6
    // "Files"): the limits, the field each described file breaks (none for
    // one that may be sent), and the name each disk name is sent under.
    val chatFiles = Json.parse(File(File(dir, "session"), "files-v1.json").readText())
    check("files in chat: limits, checks and names as the vectors say") {
        val limits = chatFileLimits()
        eq(limits.fileBytes.toLong(), chatFiles["limits"]["file_bytes"], "file_bytes")
        eq(limits.files.toLong(), chatFiles["limits"]["files"], "files")
        eq(limits.pieceBytes.toLong(), chatFiles["limits"]["piece_bytes"], "piece_bytes")
        val files = chatFiles["files"].arr()
        eq(files.size, 37)
        for (c in files) {
            val f = c["file"]
            val file = ChatFile(f["file_id"].s(), f["name"].s(), f["size"].l().toULong(), f["digest"].s(), f["media_type"].s())
            eq(chatFileCheck(file), c["breaks"], c["name"].s())
        }
        val names = chatFiles["names"].arr()
        eq(names.size, 29)
        for (c in names) eq(chatFileName(c["disk"].s()), c["sent"].s(), c["name"].s())
    }

    // --------------------------------------------------- questions and plans
    // designs/protocol/fixtures/session/approvals-v1.json (session-v1 §6a):
    // each approval_request read, or refused with why (null: any reason), and
    // each answer against its question.
    val cards = Json.parse(File(File(dir, "session"), "approvals-v1.json").readText())
    fun questionOf(q: Any?) = ApprovalQuestion(
        q["header"].s(), q["question"].s(), q["multi_select"] == true,
        q["options"].arr().map { ApprovalOption(it["label"].s(), it["description"].s()) },
    )
    check("approval cards: questions and plans read and refused as the vectors say") {
        val read = cards["read"].arr()
        eq(read.size, 12)
        for (c in read) {
            val d = c["message"]["data"]
            val want = ApprovalRequest(
                d["approval_id"].s(), d["session_id"].s(), d["process_gen"].s(), d["tool"].s(), d["summary"].s(),
                d["created_at"].l().toULong(),
                d["always_rules"].arr().map { ApprovalRule(it["rule_id"].s(), it["label"].s(), it["scope"].s()) },
                d["questions"]?.arr()?.map { questionOf(it) }, d["plan"]?.s(),
            )
            eq(approvalRequestRead(Json.write(c["message"])), want, c["name"].s())
        }
        val refused = cards["refused"].arr()
        eq(refused.size, 33)
        for (c in refused) {
            val message = Json.write(c["message"])
            val why = c["why"]
            if (why == null) throwsCode("malformed") { approvalRequestRead(message) }
            else refusedFor(why.s(), c["name"].s()) { approvalRequestRead(message) }
        }
        val alone = Json.write(read[0]["message"]["data"])
        refusedFor("not a session message", "its data alone") { approvalRequestRead(alone) }
    }
    check("an answer to a question: what keeps it from being sent") {
        val problems = cards["problems"].arr()
        eq(problems.size, 25)
        for (c in problems) {
            val a = c["answer"]
            val answer = QuestionAnswer(a["options"].arr().map { it.l().toUInt() }, a["text"]?.s())
            eq(questionAnswerProblem(questionOf(c["question"]), answer)?.name?.lowercase(), c["problem"], c["name"].s())
        }
    }

    // -------------------------------------------------- the machine's numbers
    // designs/protocol/fixtures/session/load-v1.json (session-v1 R9.18): each
    // `load` read number by number (null: not known), or refused with why.
    val loads = Json.parse(File(File(dir, "session"), "load-v1.json").readText())
    check("a host's load: read and refused as the vectors say") {
        val read = loads["read"].arr()
        eq(read.size, 5)
        for (c in read) {
            val load = loadRead(Json.write(c["message"]))
            val data = c["message"]["data"]
            eq(load.cpu?.toLong(), data["cpu"], c["name"].s())
            eq(load.cpuLong, data["cpu_long"], c["name"].s())
            eq(load.memory?.toLong(), data["memory"], c["name"].s())
            eq(load.disks.mapValues { it.value.toLong() }, data["disks"], c["name"].s())
        }
        val refused = loads["refused"].arr()
        eq(refused.size, 25)
        for (c in refused) refusedFor(c["why"].s(), c["name"].s()) { loadRead(Json.write(c["message"])) }
        refusedFor("not a session message", "its data alone") { loadRead(Json.write(read[0]["message"]["data"])) }
        throwsCode("not_strict_json") { loadRead("not json") }
    }

    // -------------------------------------------------------------- identity
    // designs/protocol/fixtures/session/identity-v1.json
    // (designs/atem-identity.md, owner decision 2026-12-16): each atem_id's
    // verdict (ASCII only) and each display name's check (any script; NFC,
    // trimmed, 1-64 scalar values, no control, format, separator or
    // private-use character, but ZWJ, ZWNJ and tags where they belong).
    val identity = Json.parse(File(File(dir, "session"), "identity-v1.json").readText())
    check("identity: atem_id and display_name as the vectors say") {
        val ids = identity["atem_id"].arr()
        eq(ids.size, 18)
        for (c in ids) eq(atemIdOk(c["id"].s()), c["valid"] == true, c["name"].s())
        val names = identity["display_name"].arr()
        eq(names.size, 78)
        for (c in names) {
            val name = c["name"].s()
            val input = c["input"].s()
            val r = displayNameCheck(input)
            eq(r.displayName, c.obj()["display_name"], "$name: name")
            eq(r.refused, c.obj()["refused"], "$name: refusal")
            eq(r.at, c.obj()["at"], "$name: character")
            eq(r.reason != null, r.refused != null, "$name: reason")
            eq(r.displayName == input, c["wire"] == true, "$name: as it travels")
        }
    }

    // --------------------------------------------------- account Credentials
    // designs/protocol/fixtures/credentials/credentials-v1.json (designs/
    // credentials.md; e2e-encryption "Test vectors (build step 5)"), with
    // credentials/device-list-v1.json, its inputs.device_list signed: the
    // four scopes and the references, a sealed value of each kind, the list
    // of names, the agent tools and the MCP servers, the c1. seals, the four
    // statements built and verified against that log, the grants' seals, every refusal (class and reason),
    // the cap, the whole reads, the floor, the base-URL and key rules, a
    // manager's CredStatementRequest and synchronous signer, a whole commit
    // through CredCommit (byte for byte, and which confirmation it asks), a
    // commit's keys granted to hosts, and who holds which key. JDK ECDSA is
    // randomized, so its signatures verify (the RFC 6979 ones are the
    // vectors' own).
    val cred = Json.parse(File(File(dir, "credentials"), "credentials-v1.json").readText())
    val credList = Json.parse(File(File(dir, "credentials"), "device-list-v1.json").readText())
    fun credLog() = MembershipLog.verify(
        credList["account_id"].s(), credList["genesis_hash"].s(),
        credList["entries"].arr().map { Json.write(it) },
        HostClock(credList["now"]["wall_ms"].l().toULong(), credList["now"]["mono_ms"].l().toULong(), credList["now"]["boot_id"].s()))
    val credIndex = unhex(cred["inputs"]["index_key"].s())
    val credAccount = cred["inputs"]["account"].s()
    val credSigner = cred["inputs"]["signer"].s()
    val credDevice = CredDevice(cred["inputs"]["device_id"].s(), unhex(cred["derived"]["device_pub"].s()))
    fun credScope(scope: String) = cred["derived"]["scope_hmac_$scope"].s()
    fun credKind(k: String) = when (k) {
        "row" -> CredStatementKind.ROW
        "manifest" -> CredStatementKind.MANIFEST
        "directory" -> CredStatementKind.DIRECTORY
        else -> CredStatementKind.GRANT
    }
    fun credCode(f: () -> Unit): Pair<String, String> {
        try {
            f()
        } catch (e: AtemException.Credential) {
            return Pair(e.code, e.detail)
        }
        throw AssertionError("expected a credential refusal")
    }
    fun credSigned(v: Any?) = CredSigned(unhex(v["statement"].s()), unhex(v["signature"].s()))
    fun credFloor(f: Any?) = CredFloor(f["counter"].l().toULong(), f["hash"] as String?)
    // The vectors' shapes as the records an app passes: a scope
    // `{scope, id?}`, a content `{kind, …}`, a names list, a key `{kid, key}`.
    val credGlobal = CredScope(CredScopeKind.GLOBAL, null)
    fun credScopeKind(k: String) = when (k) {
        "global" -> CredScopeKind.GLOBAL
        "host" -> CredScopeKind.HOST
        "group" -> CredScopeKind.GROUP
        "repo" -> CredScopeKind.REPO
        else -> null
    }
    fun credScopeOf(j: Any?) = CredScope(credScopeKind(j["scope"].s())!!, j["id"] as String?)
    fun credScopesOf(a: Any?) = a.arr().map { credScopeOf(it) }
    fun credScopeNamed(kind: String) = CredScope(credScopeKind(kind)!!, when (kind) {
        "host" -> cred["inputs"]["host_id"].s()
        "group" -> cred["inputs"]["group_id"].s()
        "repo" -> cred["inputs"]["repo_key"].s()
        else -> null
    })
    fun credStrings(a: Any?) = (a as List<Any?>?)?.map { it.s() } ?: emptyList()
    fun credListOf(j: Any?) = CredNamesList(
        j["entries"].arr().map { CredListEntry(it["ref"].s(), it["service"] as String?, it["description"].s(), credScopesOf(it["scopes"])) },
        j["defaults"].arr().map { CredListDefault(it["service"].s(), it["ref"].s(), it["group_id"] as String?) })
    fun credToolsOf(j: Any?): CredAgentTools {
        fun entry(e: Any?) = CredToolsEntry(e["id"].s(), e["on"] as Boolean, credScopesOf(e["scopes"]),
            e["name"] as String?, e["command"] as String?, e["text"] as String?)
        return CredAgentTools(j["tools"].arr().map { entry(it) }, j["rules"].arr().map { entry(it) })
    }
    fun credFieldsOf(o: Any?) = o.obj().entries.sortedBy { it.key }.map { CredField(it.key, it.value.s()) }
    fun credContentOf(j: Any?): CredContent = when (j["kind"].s()) {
        "value" -> CredContent.Value(j["value"].s(), credStrings(j["sessions"]))
        "connection" -> CredContent.Connection(credFieldsOf(j["public"]), credFieldsOf(j["secret"]), credStrings(j["sessions"]))
        "names" -> CredContent.Names(credListOf(j))
        "tools" -> CredContent.Tools(credToolsOf(j))
        else -> throw AssertionError("no such kind: ${j["kind"]}")
    }
    fun credKeyOf(j: Any?) = CredKey(j["kid"].s(), unhex(j["key"].s()))
    val credStartFloor = CredFloor(0uL, null)
    // The binding a sealed row of the vectors is under.
    fun credRowBinding(r: Any?): CredTextBinding {
        val scopeHmac = credScopeHmac(credIndex, credScopeOf(r["scope"]))
        val nameHmac = credNameHmac(credIndex, scopeHmac, r["ref"].s())
        eq(nameHmac, r["name_hmac"].s(), r["ref"].s())
        return CredTextBinding(credAccount, scopeHmac, r["kid"].s(), nameHmac, r["version"].l().toULong())
    }
    // The device list's keys as the app's provider.
    fun credManagers() = JdkKeys().also { keys ->
        for (m in cred["inputs"]["device_list"].arr()) {
            if (m["alg"] == "p256") keys.addP256(m["device_id"].s(), unhex(m["secret"].s()), unhex(m["pub"].s()))
            else keys.addEd25519(m["device_id"].s(), unhex(m["secret"].s()), unhex(m["pub"].s()))
        }
    }
    check("credentials: derivations, remotes and names") {
        for (kind in listOf("global", "host", "group", "repo")) eq(credScopeHmac(credIndex, credScopeNamed(kind)), credScope(kind), kind)
        fun repo(id: String) = CredScope(CredScopeKind.REPO, id)
        for (c in cred["remotes"]["same_scope"].arr()) {
            eq(repoKeyOfRemote(c["remote"].s()), c["repo_key"].s(), c["remote"].s())
            eq(credScopeHmac(credIndex, repo(c["repo_key"].s())), c["scope_hmac"].s(), c["remote"].s())
        }
        eq(credCode { credScopeHmac(credIndex, repo(cred["remotes"]["label_is_never_hashed"]["label"].s())) }.first, "malformed")
        for (k in cred["remotes"]["no_scope"].arr()) {
            eq(credCode { credScopeHmac(credIndex, repo(k.s())) }.first, "malformed", k.s())
            // A `local:` key is no repo: the lookup has no repo scope.
            eq(credReadOrder(k.s(), null, null), listOf(credGlobal), k.s())
        }
        for (n in cred["names"]["valid"].arr()) eq(credNameValid(n.s()), true, n.s())
        for (n in cred["names"]["invalid"].arr()) eq(credNameValid(n.s()), false, n.s())
        val same = cred["names"]["same_hmac"]
        eq(same["scope"], "repo")
        for (sp in same["spellings"].arr()) eq(credNameHmac(credIndex, credScope("repo"), sp.s()), same["name_hmac"].s())
        val per = cred["names"]["per_scope"]
        for (scope in listOf("global", "repo")) eq(credNameHmac(credIndex, credScope(scope), per["name"].s()), per[scope].s(), scope)
        for ((service, valid) in listOf("Agora" to true, "Fish Audio" to true, "" to false, " Agora" to false, "Agora:" to false)) {
            eq(credServiceValid(service), valid, service)
        }
    }
    check("credentials: the four scopes, the lookup's order and the references") {
        // A scope takes its own id. The two kinds this typed binding can't
        // write are no scope at all.
        val invalid = cred["scopes"]["invalid"].arr()
        eq(invalid.size, 21)
        var typed = 0
        for (c in invalid) {
            val kind = credScopeKind(c["scope"].s()) ?: continue
            typed++
            eq(credCode { credScopeHmac(credIndex, CredScope(kind, c["id"] as String?)) }.first, "malformed", Json.write(c))
        }
        eq(typed, 19)
        val order = cred["scopes"]["order"].arr()
        eq(order.size, 6)
        for (c in order) {
            eq(credReadOrder(c["repo"] as String?, c["group"] as String?, c["host"] as String?), credScopesOf(c["order"]), Json.write(c))
        }
        eq(credCode { credReadOrder(null, "not-a-uuid", null) }.first, "malformed")
        val repo = credScope("repo")
        val r = cred["references"]
        eq(r["valid"].arr().size, 18)
        for (c in r["valid"].arr()) {
            val kind = when (c["kind"].s()) {
                "value" -> CredRefKind.VALUE
                "connection" -> CredRefKind.CONNECTION
                "names" -> CredRefKind.NAMES
                else -> CredRefKind.TOOLS
            }
            eq(credReference(c["ref"].s()), CredReference(kind, c["service"] as String?, c["lower"].s()), c["ref"].s())
            eq(credNameHmac(credIndex, repo, c["ref"].s()), c["name_hmac"].s(), c["ref"].s())
        }
        eq(r["invalid"].arr().size, 21)
        for (c in r["invalid"].arr()) {
            val refusal = Pair("malformed", c["reason"].s())
            eq(credCode { credReference(c["ref"].s()) }, refusal, Json.write(c))
            eq(credCode { credNameHmac(credIndex, repo, c["ref"].s()) }, refusal, Json.write(c))
        }
        for (sp in r["same_hmac"]["spellings"].arr()) eq(credNameHmac(credIndex, repo, sp.s()), r["same_hmac"]["name_hmac"].s(), sp.s())
        val apart = r["not_the_same"]
        apart["refs"].arr().forEachIndexed { i, ref -> eq(credNameHmac(credIndex, repo, ref.s()), apart["name_hmacs"][i].s(), ref.s()) }
    }
    check("credentials: a sealed value of each kind, written and read strictly") {
        val sv = cred["sealed_values"]
        eq(sv["valid"].arr().size, 15)
        for (c in sv["valid"].arr()) {
            val content = credContentOf(c["content"])
            eq(credContentJson(c["ref"].s(), credScopeOf(c["scope"]), content), c["json"].s(), c["ref"].s())
            eq(credContentParse(c["json"].s()), content, c["json"].s())
        }
        eq(sv["reads_as"].arr().size, 5)
        for (c in sv["reads_as"].arr()) eq(credContentParse(c["json"].s()), credContentOf(c["content"]), c["json"].s())
        eq(sv["invalid"].arr().size, 56)
        for (c in sv["invalid"].arr()) eq(credCode { credContentParse(c["json"].s()) }, Pair("malformed", c["reason"].s()), c["json"].s())
        eq(sv["refused_for"].arr().size, 19)
        for (c in sv["refused_for"].arr()) {
            val content = credContentParse(c["json"].s())
            eq(credCode { credContentJson(c["ref"].s(), credScopeOf(c["scope"]), content) }, Pair("malformed", c["reason"].s()), c["json"].s())
        }
        // The bound is on the JSON as written.
        fun value(bytes: Int) = CredContent.Value("x".repeat(bytes), emptyList())
        val fit = sv["bound"]["value_bytes_that_fit"].l().toInt()
        eq(credContentJson("NAME", credGlobal, value(fit)).length.toLong(), sv["bound"]["bytes"].l())
        eq(credCode { credContentJson("NAME", credGlobal, value(fit + 1)) }, Pair("malformed", "a sealed value is at most 65,536 bytes"))
    }
    check("credentials: the list of names") {
        val nl = cred["names_list"]
        fun listJson(content: CredContent) = credContentJson("atem.names", credGlobal, content)
        eq(nl["valid"].arr().size, 3)
        for (c in nl["valid"].arr()) {
            val content = credContentOf(c["content"])
            eq(listJson(content), c["json"].s())
            eq(credContentParse(c["json"].s()), content)
        }
        eq(nl["invalid"].arr().size, 48)
        for (c in nl["invalid"].arr()) eq(credCode { credContentParse(c["json"].s()) }, Pair("malformed", c["reason"].s()), c["json"].s())
        // The counts' bounds.
        eq(nl["bounds"].arr().size, 4)
        for (c in nl["bounds"].arr()) {
            fun entry(reference: String) = CredListEntry(reference, null, "", listOf(credGlobal))
            val count = c["count"].l().toInt()
            val list = if (c["what"] == "entries") {
                CredNamesList((0 until count).map { entry("N%04d".format(it)) }, emptyList())
            } else {
                CredNamesList(listOf(entry("Agora:dev")),
                    (0 until count).map { CredListDefault("Agora", "Agora:dev", "%08x-0000-4000-8000-000000000000".format(it)) })
            }
            val what = "${c["what"]} $count"
            if (c["reason"] == null) {
                val text = utf8(listJson(CredContent.Names(list)))
                eq(text.size.toLong(), c["bytes"].l(), what)
                eq(credStatementHash(text), c["sha256"].s(), what)
            } else {
                eq(credCode { credNamesHasName(list, "N0000") }, Pair("malformed", c["reason"].s()), what)
            }
        }
        // What a service alone means, and which word is a named value.
        val lookup = nl["lookup"]
        val list = (credContentParse(lookup["json"].s()) as CredContent.Names).list
        eq(lookup["service_alone"].arr().size, 9)
        for (c in lookup["service_alone"].arr()) {
            eq(credNamesServiceAlone(list, c["service"].s(), c["group_id"] as String?),
                CredServiceAlone(c["group_default"] as String?, c["default"] as String?, credStrings(c["credentials"]), c["only"] as String?),
                Json.write(c))
        }
        eq(lookup["has_name"].arr().size, 9)
        for (c in lookup["has_name"].arr()) eq(credNamesHasName(list, c["word"].s()), c["named_value"], c["word"].s())
        // An entry is found by its reference in a scope it lists, and in no other.
        for (e in list.entries) for (scope in e.scopes) eq(credNamesEntry(list, e.reference, scope), e, e.reference)
        eq(credNamesEntry(list, list.entries[0].reference, CredScope(CredScopeKind.HOST, "host-elsewhere")), null)
    }
    check("credentials: the agent tools") {
        val at = cred["agent_tools"]
        fun kind(k: Any?) = if (k == "rule") CredToolsKind.RULE else CredToolsKind.TOOL
        eq(credToolsBuiltIn(), at["built_in"].arr().map {
            CredBuiltInTool(it["id"].s(), kind(it["kind"]), it["name"].s(), it["command"] as String?, it["text"] as String?, it["on"] as Boolean)
        })
        fun read(json: String) = (credContentParse(json) as CredContent.Tools).tools
        val rows = at["rows"].arr()
        eq(rows.size, 5)
        for (c in rows) {
            val json = c["json"].s()
            val row = read(json)
            val effective = c["effective"].arr().map {
                CredShownTool(it["id"].s(), kind(it["kind"]), it["built_in"] as Boolean, it["text_changed"] as Boolean, it["on"] as Boolean,
                    credScopesOf(it["scopes"]), it["name"].s(), it["command"] as String?, it["text"] as String?)
            }
            eq(credToolsEffective(row), effective, json)
            eq(credToolsTotal(row).toLong(), c["bytes"].l(), json)
            eq(credToolsCheck(row), null, json)
            if (row.tools.isEmpty() && row.rules.isEmpty()) {
                // No row says the same as an empty one.
                eq(credToolsEffective(null), effective)
                eq(credToolsTotal(null).toLong(), c["bytes"].l())
            }
        }
        eq(at["refused"].arr().size, 33)
        for (c in at["refused"].arr()) {
            val name = c["name"].s()
            val row = credToolsOf(Json.parse(c["json"].s()))
            val why = credToolsCheck(row)!!
            eq(listOf(why.code.name.lowercase(), why.kind?.name?.lowercase(), why.index?.toLong()), listOf(c["code"], c["kind"], c["index"]), name)
            val refusal = Pair("malformed", c["reason"].s())
            eq(credCode { read(c["json"].s()) }, refusal, name)
            eq(credCode { credToolsEffective(row) }, refusal, name)
            eq(credCode { credToolsTotal(row) }, refusal, name)
        }
        // A scope only a record can hold is the entry's `scopes`.
        val row = read(rows[0]["json"].s())
        val moved = row.tools[0].copy(scopes = listOf(CredScope(CredScopeKind.GLOBAL, "dev-1")))
        eq(credToolsCheck(CredAgentTools(listOf(moved), row.rules)), CredToolsRefusal(CredToolsCode.SCOPES, CredToolsKind.TOOL, 0u))
        // Over the limit a row is read, but not saved.
        eq(at["limit"]["rows"].arr().size, 2)
        for (c in at["limit"]["rows"].arr()) {
            val limited = read(c["json"].s())
            eq(credToolsTotal(limited).toLong(), c["bytes"].l())
            eq(credToolsCheck(limited)?.code?.name?.lowercase(), c["code"] as String?)
        }
        eq(at["invalid"].arr().size, 14)
        for (c in at["invalid"].arr()) eq(credCode { read(c["json"].s()) }, Pair("malformed", c["reason"].s()), c["json"].s())
    }
    check("credentials: MCP servers, and the settings pasted for one") {
        val ms = cred["mcp_servers"]
        for (c in ms["agent_names"].arr()) eq(credMcpAgentName(c["name"].s()), c["agent_name"].s(), c["name"].s())
        eq(ms["valid"].arr().size, 9)
        for (c in ms["valid"].arr()) eq(credMcpCheck("work", credFieldsOf(c["public"]), credFieldsOf(c["secret"])), null, Json.write(c))
        fun told(why: CredMcpRefusal?) = Pair(why?.code?.name?.lowercase(), why?.member)
        fun wanted(c: Any?) = Pair(c["code"] as String?, c["member"] as String?)
        eq(ms["refused"].arr().size, 54)
        for (c in ms["refused"].arr()) {
            eq(told(credMcpCheck(c["name"].s(), credFieldsOf(c["public"]), credFieldsOf(c["secret"]))), wanted(c), Json.write(c))
        }
        eq(ms["addresses"].arr().size, 12)
        for (c in ms["addresses"].arr()) {
            val split = credMcpSplitAddress(c["address"].s())
            eq(Pair(split.url, split.query), Pair(c["url"] as String?, c["query"] as String?), Json.write(c))
            eq(told(split.refusal), wanted(c), Json.write(c))
        }
        eq(ms["pasted"].arr().size, 24)
        for (c in ms["pasted"].arr()) {
            val text = c["text"].s()
            val got = credMcpReadPasted(text)
            eq(told(got.refusal), wanted(c), text)
            val servers = c["servers"] as List<Any?>? ?: emptyList()
            eq(got.servers.map { it.name }, servers.map { it["name"] }, text)
            got.servers.zip(servers).forEach { (server, x) ->
                eq(told(server.refusal), wanted(x), text)
                eq(server.refusal?.name, x["in_member"] as String?, text)
                eq(server.nameRefusal?.name?.lowercase(), x["name_code"] as String?, text)
                eq(server.publicFields.sortedBy { it.name }, x["public"]?.let { credFieldsOf(it) } ?: emptyList<CredField>(), text)
                eq(server.secretFields.sortedBy { it.name }, x["secret"]?.let { credFieldsOf(it) } ?: emptyList<CredField>(), text)
            }
        }
        eq(credMcpReadPasted("""{"a":{"command":"${"x".repeat(65536)}"}}"""),
            CredPasted(emptyList(), CredMcpRefusal(CredMcpCode.SIZE, null, null)))
    }
    check("credentials: rows, c1. texts and their statements") {
        val log = credLog()
        for (r in cred["rows"].arr()) {
            val scopeName = r["scope"].s()
            val sk = cred["inputs"]["scope_keys"][scopeName]
            val binding = CredTextBinding(credAccount, credScope(scopeName), sk["kid"].s(), r["name_hmac"].s(), r["version"].l().toULong())
            val key = unhex(sk["key"].s())
            val scope = credScopeNamed(scopeName)
            val name = r["name"].s()
            // The row's value is the sealed JSON of a named value.
            val content = CredContent.Value(r["value"].s(), emptyList())
            eq(credContentJson(name, scope, content), r["sealed"].s())
            eq(hex(credAssociatedData(CredTextKind.VALUE, binding)), r["value_aad"].s())
            eq(hex(credAssociatedData(CredTextKind.DISPLAY_NAME, binding)), r["name_aad"].s())
            eq(credSealValueWithNonce(key, binding, name, scope, content, unhex(r["value_nonce"].s())), r["value_c1"].s())
            eq(credSealNameWithNonce(key, binding, name, unhex(r["name_nonce"].s())), r["name_c1"].s())
            eq(credCtHash(r["value_c1"].s()), r["ct_hash"].s())
            eq(credCtHash(r["name_c1"].s()), r["name_ct_hash"].s())
            eq(credOpenValue(key, binding, name, scope, r["value_c1"].s()), content)
            eq(credOpenName(key, binding, r["name_c1"].s()), name)
            eq(credCode { credOpenName(key, binding, r["value_c1"].s()) }.first, "mismatch")
            eq(credOpenValue(key, binding, name, scope, credSealValue(key, binding, name, scope, content)), content)
            eq(credOpenName(key, binding, credSealName(key, binding, name)), name)
            val row = CredStatement.Row(CredRow(credAccount, credSigner, credScope(scopeName), sk["kid"].s(), r["name_hmac"].s(),
                r["version"].l().toULong(), r["ct_hash"].s(), r["name_ct_hash"].s()))
            val bytes = credStatementEncode(row)
            eq(hex(bytes), r["statement"].s())
            eq(credStatementParse(CredStatementKind.ROW, bytes), row)
            eq(verifyCredStatement(log, CredStatementKind.ROW, bytes, unhex(r["signature"].s()), null, r["value_c1"].s()), row)
        }
        // A connection, one for a session, the list of names and the agent
        // tools.
        val sealedRows = cred["sealed_values"]["rows"].arr()
        eq(sealedRows.size, 4)
        for (r in sealedRows) {
            val key = unhex(r["key"].s())
            val scope = credScopeOf(r["scope"])
            val binding = credRowBinding(r)
            val content = credContentOf(r["content"])
            val reference = r["ref"].s()
            eq(credSealValueWithNonce(key, binding, reference, scope, content, unhex(r["value_nonce"].s())), r["value_c1"].s(), reference)
            eq(credSealNameWithNonce(key, binding, reference, unhex(r["name_nonce"].s())), r["name_c1"].s(), reference)
            eq(credOpenValue(key, binding, reference, scope, r["value_c1"].s()), content, reference)
            eq(credOpenName(key, binding, r["name_c1"].s()), reference)
        }
        // A row whose value isn't a sealed value's JSON: an integrity failure.
        val bare = cred["sealed_values"]["not_sealed_json"]
        eq(credCode { credOpenValue(unhex(bare["key"].s()), credRowBinding(bare), bare["ref"].s(), credScopeOf(bare["scope"]), bare["value_c1"].s()) },
            Pair(bare["class"].s(), bare["reason"].s()))
        eq(credRefusalExit(bare["class"].s())?.toInt(), 6)
    }
    check("credentials: manifests, the directory and grants") {
        val log = credLog()
        for (m in cred["manifests"].arr()) {
            val manifest = CredStatement.Manifest(CredManifest(credAccount, credSigner, credScope(m["scope"].s()), m["kid"].s(),
                m["counter"].l().toULong(),
                m["entries"].arr().reversed().map { CredManifestEntry(it["name_hmac"].s(), it["version"].l().toULong(), it["ct_hash"].s()) }))
            val bytes = credStatementEncode(manifest)
            eq(hex(bytes), m["statement"].s())
            eq(credStatementHash(bytes), m["manifest_hash"].s())
            verifyCredStatement(log, CredStatementKind.MANIFEST, bytes, unhex(m["signature"].s()), null, null)
        }
        val d = cred["directory"]
        val directory = CredStatement.Directory(CredDirectory(credAccount, credSigner, d["counter"].l().toULong(), d["index_kid"].s(),
            d["entries"].arr().reversed().map {
                CredDirectoryPin(it["scope_hmac"].s(), it["manifest_counter"].l().toULong(), it["manifest_hash"].s(), it["kid"].s())
            }))
        val dbytes = credStatementEncode(directory)
        eq(hex(dbytes), d["statement"].s())
        verifyCredStatement(log, CredStatementKind.DIRECTORY, dbytes, unhex(d["signature"].s()), null, null)
        for (g in cred["grants"].arr()) {
            val type = if (g["type"] == "index") CredGrantType.INDEX else CredGrantType.SCOPE
            val scope = g["scope_hmac"].s().ifEmpty { null }
            eq(hex(credGrantInfo(credAccount, type, credDevice, g["kid"].s(), scope)), g["info"].s())
            val sealed = credSealGrantWithIkm(credAccount, type, credDevice, g["kid"].s(), scope, unhex(g["key"].s()), unhex(g["ikm_e"].s()))
            eq(hex(sealed.encappedKey), g["encapped_key"].s())
            eq(hex(sealed.ciphertext), g["ciphertext"].s())
            eq(sealed.sealedHash, g["sealed_hash"].s())
            val bytes = credStatementEncode(CredStatement.Grant(CredGrant(credAccount, credSigner, type, credDevice.deviceId,
                credDevice.devicePub, g["kid"].s(), scope, g["dir_counter"].l().toULong(), sealed.sealedHash)))
            eq(hex(bytes), g["statement"].s())
            val v = verifyCredStatement(log, CredStatementKind.GRANT, bytes, unhex(g["signature"].s()), credDevice, null) as CredStatement.Grant
            eq(v.grant.kid, g["kid"].s())
            eq(v.grant.dirCounter, g["dir_counter"].l().toULong())
        }
    }
    check("credentials: every refusal, its class and reason in the order, and the cap") {
        val log = credLog()
        val refusals = cred["refusals"].arr()
        eq(refusals.size, 44)
        for (c in refusals) {
            val ctx = c.obj()["context"]
            val (code, detail) = credCode {
                verifyCredStatement(log, credKind(c["kind"].s()), unhex(c["statement"].s()), unhex(c["signature"].s()),
                    credDevice, ctx?.let { it["value_c1"].s() })
            }
            val e = c["expect"]
            eq(code, e["class"].s(), c["name"].s())
            eq(detail, e["reason"].s(), c["name"].s())
            if (e.obj().containsKey("exit")) eq(credRefusalExit(code)?.toLong(), e["exit"].l(), c["name"].s())
        }
        for (c in cred["at_cap"].arr()) {
            verifyCredStatement(log, credKind(c["kind"].s()), unhex(c["statement"].s()), unhex(c["signature"].s()), credDevice, null)
        }
        // A frozen (forked) list verifies and signs nothing (list_frozen, exit 5).
        val row = cred["rows"][2]
        val frozen = credLog()
        val n = credList["now"]
        frozen.extend(listOf(Json.write(credList["fork"])), HostClock(n["wall_ms"].l().toULong(), n["mono_ms"].l().toULong(), n["boot_id"].s()))
        eq(frozen.frozen() != null, true, "the fork freezes the list")
        eq(credCode { verifyCredStatement(frozen, CredStatementKind.ROW, unhex(row["statement"].s()), unhex(row["signature"].s()), null, null) }.first,
            "list_frozen")
        eq(credRefusalExit("list_frozen")?.toInt(), 5)
        eq(credCode { CredStatementRequest(frozen, CredStatementKind.ROW, unhex(row["statement"].s()), "mgr-1", "mgr-1") }.first, "list_frozen")
        // A host, a removed host and the recovery key are never signers.
        val fields = (credStatementParse(CredStatementKind.ROW, unhex(row["statement"].s())) as CredStatement.Row).row
        for (signer in listOf("dev-1", "host-old", "recovery")) {
            val bytes = credStatementEncode(CredStatement.Row(fields.copy(signer = signer)))
            eq(credCode { verifyCredStatement(log, CredStatementKind.ROW, bytes, ByteArray(64), null, null) }.first, "signer_not_manager", signer)
        }
        // A grant is verified for this host's device; the Station's any-device check apart.
        val g = cred["grants"][1]
        eq(credCode { verifyCredStatement(log, CredStatementKind.GRANT, unhex(g["statement"].s()), unhex(g["signature"].s()), null, null) }.first,
            "mismatch")
        eq(verifyCredGrantAnyDevice(log, unhex(g["statement"].s()), unhex(g["signature"].s())).kid, g["kid"].s())
    }
    check("credentials: whole reads and the floor") {
        val log = credLog()
        val grants = cred["grants"].arr().map { credSigned(it) }
        val reads = cred["reads"].arr()
        eq(reads.size, 15)
        for (c in reads) {
            val o = credCheckRead(log, CredReadInput(credDevice, credFloor(c["floor"]),
                c["grant_refs"].arr().map { grants[it.l().toInt()] }, credSigned(c["directory"]),
                if (c.obj().containsKey("refetch")) credSigned(c["refetch"]) else null,
                c["scope_hmac"].s(), c["name_hmac"].s(), credSigned(c["manifest"]), credSigned(c["row"]),
                c["value_c1"].s(), c["name_c1"].s()))
            val e = c["expect"]
            eq(o.exit.toLong(), e["exit"].l(), c["case"].s())
            eq(o.code, e.obj()["class"], c["case"].s())
            eq(o.reason, e.obj()["reason"], c["case"].s())
            eq(o.floor, credFloor(e["floor_after"]), c["case"].s())
        }
        var floor = credFloor(cred["floor"]["start"])
        for (step in cred["floor"]["steps"].arr()) {
            if (step.obj().containsKey("grant_dir_counter")) {
                floor = credFloorAfterGrant(floor, step["grant_dir_counter"].l().toULong())
            } else if (step["accepted"] == true) {
                floor = credFloorAcceptDirectory(floor, step["directory_counter"].l().toULong(), step["directory_hash"].s())
            } else {
                eq(credCode { credFloorAcceptDirectory(floor, step["directory_counter"].l().toULong(), step["directory_hash"].s()) },
                    Pair("mismatch", step["refused"].s()))
            }
            eq(floor, credFloor(step["floor_after"]))
        }
    }
    check("credentials: the base-URL and key rules") {
        var checked = 0
        for (c in cred["resolve_anthropic"].arr()) {
            val e = c["expect"]
            val scope = e.obj()["scope"] as String? ?: continue
            val entries = c["scopes"][scope]["entries"].obj()
            fun get(n: String) = entries.entries.firstOrNull { it.key.equals(n, ignoreCase = true) }?.value as String?
            val key = get("ANTHROPIC_API_KEY") ?: get("ANTHROPIC_AUTH_TOKEN")
            when (e.obj()["detail"]) {
                "base_url_invalid" -> { eq(credBaseUrlValid(get("ANTHROPIC_BASE_URL")!!), false, c["case"].s()); checked++ }
                "key_invalid" -> { eq(credKeyValid(key!!), false, c["case"].s()); checked++ }
                null -> if (e.obj().containsKey("upstream")) {
                    eq(credKeyValid(key!!), true, c["case"].s())
                    eq(get("ANTHROPIC_BASE_URL")?.let { credBaseUrlValid(it) } ?: (e["upstream"] == credDefaultUpstream()), true, c["case"].s())
                    checked++
                }
            }
        }
        eq(checked, 29)
        // Codex's (resolve_openai): OPENAI_API_KEY and OPENAI_BASE_URL under
        // the same rules, the default base URL with its /v1.
        checked = 0
        for (c in cred["resolve_openai"].arr()) {
            val e = c["expect"]
            val scope = e.obj()["scope"] as String? ?: continue
            val entries = c["scopes"][scope]["entries"].obj()
            fun get(n: String) = entries.entries.firstOrNull { it.key.equals(n, ignoreCase = true) }?.value as String?
            val key = get("OPENAI_API_KEY")
            when (e.obj()["detail"]) {
                "base_url_invalid" -> { eq(credBaseUrlValid(get("OPENAI_BASE_URL")!!), false, c["case"].s()); checked++ }
                "key_invalid" -> { eq(credKeyValid(key!!), false, c["case"].s()); checked++ }
                null -> if (e.obj().containsKey("upstream")) {
                    eq(credKeyValid(key!!), true, c["case"].s())
                    eq(get("OPENAI_BASE_URL")?.let { credBaseUrlValid(it) } ?: (e["upstream"] == credDefaultOpenaiBaseUrl()), true, c["case"].s())
                    checked++
                }
            }
        }
        eq(checked, 11)
        eq(credDefaultOpenaiBaseUrl(), "https://api.openai.com/v1")
    }
    check("credentials: a manager's request and synchronous signer (a fresh confirmation)") {
        val log = credLog()
        val managers = credManagers()
        for ((kind, v) in listOf(CredStatementKind.ROW to cred["rows"][2], CredStatementKind.MANIFEST to cred["manifests"][1],
                CredStatementKind.DIRECTORY to cred["directory"], CredStatementKind.GRANT to cred["grants"][0])) {
            val statement = unhex(v["statement"].s())
            val request = CredStatementRequest(log, kind, statement, "mgr-1", "mgr-1")
            val sr = request.signRequest()
            eq(sr.purpose, SigningPurpose.CREDENTIALS, "purpose")
            eq(sr.freshConfirmation, true, "a fresh confirmation")
            eq(sr.bodyJson, null, "no body")
            eq(hex(sr.input), v["statement"].s(), "the statement is the input")
            eq(hex(request.statementBytes()), v["statement"].s())
            eq(hex(request.finish(unhex(v["signature"].s()))), v["signature"].s(), "the vector's signature")
            val raw = managers.sign(sr)
            verifyCredStatement(log, kind, statement, request.finish(raw), credDevice, if (kind == CredStatementKind.ROW) cred["rows"][2]["value_c1"].s() else null)
            val synced = signCredStatement(managers, log, kind, statement, "mgr-1", "mgr-1")
            verifyCredStatement(log, kind, statement, synced, credDevice, null)
            eq(credCode { signCredStatement(managers, log, kind, statement, "mgr-1", "viewer-1") }.first, "bad_signature")
        }
        eq(credCode { CredStatementRequest(log, CredStatementKind.ROW, unhex(cred["rows"][2]["statement"].s()), "mgr-ed", "mgr-ed") }.first,
            "signer_mismatch")
        for (c in cred["refusals"].arr()) {
            val name = c["name"].s()
            val cls = c["expect"]["class"].s()
            if (!name.startsWith("row signed by ") || !cls.startsWith("signer_")) continue
            val signer = name.removePrefix("row signed by ").substringBefore(',')
            eq(credCode { CredStatementRequest(log, CredStatementKind.ROW, unhex(c["statement"].s()), signer, signer) }.first, cls, name)
        }
        eq(credTakeoverCounter(7uL), 7uL + (1uL shl 32))
        eq(credCode { credCheckCounter(7uL, 7uL) }.first, "counter_refused")
    }
    // A commit case's input (the directory and each scope's state as the
    // Station gave them, the app's floor at its start) and its changes.
    fun credCommitInput(c: Any?) = CredCommitInput(
        c["signer"].s(), credKeyOf(cred["commits"]["index"]), credStartFloor,
        c["directory"]?.let { credSigned(it) },
        c["scopes"].arr().map { s ->
            CredScopeState(credScopeOf(s["scope"]), credKeyOf(s), credSigned(s["manifest"]),
                s["rows"].arr().map { CredStoredRow(credSigned(it), it["value_c1"].s(), it["name_c1"].s()) })
        })
    fun credChangeOf(j: Any?): CredChange {
        val scope = j["scope"]?.let { credScopeOf(it) }
        return when (j["change"].s()) {
            "put" -> CredChange.Put(scope!!, j["ref"].s(), credContentOf(j["content"]))
            "delete" -> CredChange.Delete(scope!!, j["ref"].s())
            "add_scope" -> CredChange.AddScope(scope!!, credKeyOf(j))
            "delete_scope" -> CredChange.DeleteScope(scope!!)
            "new_key" -> CredChange.NewKey(scope!!, credKeyOf(j))
            "new_index_key" -> CredChange.NewIndexKey(credKeyOf(j))
            "names" -> CredChange.Names(credListOf(j["content"]))
            "tools" -> CredChange.Tools(credToolsOf(j["content"]))
            "remove_sessions" -> CredChange.RemoveSessions(scope!!, j["ref"].s(), credStrings(j["sessions"]))
            else -> throw AssertionError("no such change: ${j["change"]}")
        }
    }
    fun credChangesOf(c: Any?) = c["changes"].arr().map { credChangeOf(it) }
    fun credKeyToGrantOf(j: Any?) = CredKeyToGrant(
        if (j["type"] == "index") CredGrantType.INDEX else CredGrantType.SCOPE,
        j["scope"]?.let { credScopeOf(it) }, j["scope_hmac"] as String?, j["kid"].s(), j["dir_counter"].l().toULong())
    check("credentials: a commit, byte for byte, says which confirmation it asks") {
        val log = credLog()
        val managers = credManagers()
        val cases = cred["commits"]["cases"].arr()
        eq(cases.size, 37)
        val routine = ArrayList<String>()
        for (c in cases) {
            val name = c["name"].s()
            val e = c["expect"]
            val isRoutine = e["confirmation"] == "routine"
            val nonces = c["nonces"].arr().map { unhex(it.s()) }
            val commit = CredCommit.withNonces(log, credCommitInput(c), credChangesOf(c), "mgr-1", nonces)
            eq(commit.confirmation(), if (isRoutine) CredConfirmation.ROUTINE else CredConfirmation.FRESH, name)
            if (commit.confirmation() == CredConfirmation.ROUTINE) routine.add(name)
            val rows = commit.rows()
            val expectRows = e["rows"].arr()
            eq(rows.size, expectRows.size, name)
            rows.forEachIndexed { i, row ->
                val x = expectRows[i]
                eq(row.scope, credScopeOf(x["scope"]), name)
                eq(listOf(row.scopeHmac, row.nameHmac, row.valueC1, row.nameC1, hex(row.statement)),
                    listOf(x["scope_hmac"], x["name_hmac"], x["value_c1"], x["name_c1"], x["statement"]), name)
                eq((credStatementParse(CredStatementKind.ROW, row.statement) as CredStatement.Row).row.version, x["version"].l().toULong(), name)
            }
            eq(commit.deletedRows(), e["deleted_rows"].arr().map { CredDeletedRow(it["scope_hmac"].s(), it["name_hmac"].s()) }, name)
            eq(commit.manifests().map { hex(it) }, e["manifests"].arr().map { it["statement"].s() }, name)
            eq(commit.deletedScopes(), credStrings(e["deleted_scopes"]), name)
            eq(hex(commit.directory()), e["directory"]["statement"].s(), name)
            eq(commit.grants(), e["grants"].arr().map { credKeyToGrantOf(it) }, name)
            eq(commit.size().toLong(), e["size"].l(), name)
            // What the signer's key is asked: one request per statement, in
            // the commit's order, its purpose the commit's confirmation.
            val signed = expectRows + e["manifests"].arr() + listOf(e["directory"])
            eq(commit.statements().map { hex(it) }, signed.map { it["statement"].s() }, name)
            val purpose = if (isRoutine) SigningPurpose.CREDENTIALS_ROUTINE else SigningPurpose.CREDENTIALS
            val requests = commit.signRequests()
            eq(requests.size, signed.size, name)
            requests.forEachIndexed { i, sr ->
                eq(sr.purpose, purpose, name)
                eq(sr.freshConfirmation, !isRoutine, name)
                eq(sr.keyId, "mgr-1")
                eq(sr.bodyJson, null, "no body")
                eq(hex(sr.input), signed[i]["statement"].s(), name)
            }
            // The vectors' signatures (RFC 6979) through finish; a signature
            // of another statement, or another number of them, is refused.
            val signatures = signed.map { unhex(it["signature"].s()) }
            eq(commit.finish(signatures).map { hex(it.statement) to hex(it.signature) },
                signed.map { it["statement"].s() to it["signature"].s() }, name)
            eq(credCode { commit.finish(signatures.drop(1)) }, Pair("malformed", "a commit takes one signature for each of its statements"), name)
            eq(credCode { commit.finish(signatures.drop(1) + listOf(signatures[0])) }.first, "bad_signature", name)
            // Through the provider: it is asked the commit's purpose for
            // every statement, and its signatures verify.
            val asked = managers.requests.size
            eq(signCredCommit(managers, commit).map { hex(it.statement) }, signed.map { it["statement"].s() }, name)
            eq(managers.requests.drop(asked).map { it.purpose }, signed.map { purpose }, name)
            // Two nonces for every row it seals.
            eq(credCode { CredCommit.withNonces(log, credCommitInput(c), credChangesOf(c), "mgr-1", nonces + listOf(ByteArray(24))) },
                Pair("malformed", "a commit takes two nonces for every row it seals"), name)
            // With nonces of its own: the same confirmation, other seals, and
            // a reader takes it (the directory above the one before, each
            // manifest its pin, each row its manifest's entry).
            val fresh = CredCommit(log, credCommitInput(c), credChangesOf(c), "mgr-1")
            eq(fresh.confirmation(), commit.confirmation(), name)
            val freshRows = fresh.rows()
            freshRows.forEachIndexed { i, row -> eq(row.valueC1 != expectRows[i]["value_c1"], true, name) }
            val all = signCredCommit(managers, fresh)
            val floor = c["directory"]?.let { credCheckDirectory(log, credStartFloor, credSigned(it)).floor } ?: credStartFloor
            val directory = all.last()
            val checked = credCheckDirectory(log, floor, directory)
            eq(checked.floor.counter, floor.counter + 1uL, name)
            for (manifest in all.subList(freshRows.size, all.size - 1)) {
                val scopeHmac = (credStatementParse(CredStatementKind.MANIFEST, manifest.statement) as CredStatement.Manifest).manifest.scopeHmac
                eq(credCheckManifest(log, checked.floor, directory, scopeHmac, manifest) is CredManifestPin.Pinned, true, name)
                freshRows.forEachIndexed { i, row ->
                    if (row.scopeHmac == scopeHmac) {
                        credCheckRow(log, checked.floor, directory, scopeHmac, manifest, row.nameHmac, all[i], row.valueC1, row.nameC1)
                    }
                }
            }
        }
        eq(routine, listOf("a_new_key_from_the_service", "a_session_ended", "a_new_key_with_its_sessions_row",
            "the_last_session_ended", "a_connection_ticked_as_a_whole", "another_connection_ticked",
            "only_the_secret_changed", "built_in_tools_ticked", "agent_tools_ticked_moved_and_removed",
            "a_built_in_tools_text_put_back", "an_mcp_server_off"))
    }
    check("credentials: a commit that breaks a rule, or isn't on a verified state, is refused") {
        val log = credLog()
        val refused = cred["commits"]["refused"].arr()
        eq(refused.size, 48)
        // A manifest that isn't the directory's pin, or isn't its scope's,
        // is refused by the binding's own check of the state, in the
        // reader's words.
        val bindingsWords = mapOf(
            "a_stale_manifest" to "the manifest counter isn't the directory's pin",
            "a_manifest_of_another_scope" to "the manifest's scope_hmac isn't the scope asked for (not in the directory)")
        for (c in refused) {
            val name = c["name"].s()
            val (code, detail) = credCode { CredCommit(log, credCommitInput(c), credChangesOf(c), c["signer"].s()) }
            eq(code, c["class"].s(), name)
            eq(detail, bindingsWords[name] ?: c["reason"].s(), name)
        }
        // What the binding checks itself before the core builds: the
        // directory against the app's floor, each manifest as the
        // directory's pin, and a first commit only on a floor that saw no
        // directory.
        val c = cred["commits"]["cases"].arr().first { it["name"] == "a_new_key_from_the_service" }
        fun build(of: Any?, edit: (CredCommitInput) -> CredCommitInput) = CredCommit(log, edit(credCommitInput(of)), credChangesOf(of), "mgr-1")
        fun forged(s: CredSigned) = CredSigned(s.statement, s.signature.copyOf().also { it[7] = (it[7].toInt() xor 1).toByte() })
        build(c) { it }
        eq(credCode { build(c) { it.copy(directory = forged(it.directory!!)) } }.first, "bad_signature", "a forged directory")
        eq(credCode { build(c) { it.copy(floor = CredFloor(1uL shl 40, null)) } }.first, "mismatch", "below the floor")
        eq(credCode { build(c) { i -> i.copy(scopes = listOf(i.scopes[0].copy(manifest = forged(i.scopes[0].manifest))) + i.scopes.drop(1)) } }.first,
            "bad_signature", "a forged manifest")
        eq(credCode { build(c) { it.copy(directory = null) } }, Pair("mismatch", "a scope's manifest isn't the directory's pin"))
        val first = cred["commits"]["cases"][0]
        eq(first["directory"], null, "the account's first commit")
        eq(credCode { build(first) { it.copy(floor = CredFloor(3uL, null)) } }.first, "counter_refused")
        eq(credCode { build(first) { it.copy(index = CredKey(it.index.kid, it.index.key.copyOfRange(1, it.index.key.size))) } }.first,
            "malformed", "a short index key")
    }
    check("credentials: a commit at its size is taken, one over it refused") {
        val z = cred["commits"]["size"]
        val scope = credScopeOf(z["scope"])
        val rows = z["rows"].l().toInt()
        fun put(i: Int, length: Long): CredChange = CredChange.Put(scope, "LARGE_" + i.toString().padStart(3, '0'),
            CredContent.Value("x".repeat(length.toInt()), listOf(z["session"].s())))
        fun build(last: Long) = CredCommit(credLog(),
            CredCommitInput(credSigner, credKeyOf(cred["commits"]["index"]), credStartFloor, null, listOf()),
            listOf<CredChange>(CredChange.AddScope(scope, credKeyOf(z))) +
                (0 until rows).map { put(it, if (it == rows - 1) last else z["largest"].l()) },
            credSigner)
        val (at, over) = z["cases"].arr()
        eq(at["size"], z["max"])
        eq(build(at["last"].l()).size().toLong(), at["size"].l())
        eq(credCode { build(over["last"].l()) }, Pair(over["class"].s(), over["reason"].s()))
    }
    check("credentials: a commit's keys, granted to current hosts") {
        val log = credLog()
        val managers = credManagers()
        val grants = cred["commits"]["grants"].arr()
        eq(grants.size, 4)
        for (g in grants) {
            eq(g["device_id"].s(), credDevice.deviceId)
            val toGrant = credKeyToGrantOf(g["grant"])
            // The vector's ephemeral: its seal and its statement byte for
            // byte; signed as any one statement, with a fresh confirmation.
            val made = credGrantRequestWithIkm(log, "mgr-1", toGrant, credKeyOf(g), credDevice, unhex(g["ikm_e"].s()))
            eq(listOf(hex(made.sealed.encappedKey), hex(made.sealed.ciphertext), hex(made.statement)),
                listOf(g["encapped_key"], g["ciphertext"], g["statement"]))
            val request = CredStatementRequest(log, CredStatementKind.GRANT, made.statement, "mgr-1", "mgr-1")
            val sr = request.signRequest()
            eq(sr.purpose to sr.freshConfirmation, SigningPurpose.CREDENTIALS to true)
            eq(hex(request.finish(unhex(g["signature"].s()))), g["signature"].s())
            // A fresh ephemeral: another seal, which its statement names; the
            // host takes it.
            val fresh = credGrantRequest(log, "mgr-1", toGrant, credKeyOf(g), credDevice)
            eq(hex(fresh.sealed.encappedKey) != g["encapped_key"], true)
            val parsed = (credStatementParse(CredStatementKind.GRANT, fresh.statement) as CredStatement.Grant).grant
            eq(listOf(parsed.sealedHash, parsed.kid, parsed.scopeHmac, parsed.dirCounter, parsed.grantType, parsed.deviceId, hex(parsed.devicePub)),
                listOf(fresh.sealed.sealedHash, toGrant.kid, toGrant.scopeHmac, toGrant.dirCounter, toGrant.grantType, credDevice.deviceId,
                    cred["derived"]["device_pub"].s()))
            val signature = signCredStatement(managers, log, CredStatementKind.GRANT, fresh.statement, "mgr-1", "mgr-1")
            verifyCredStatement(log, CredStatementKind.GRANT, fresh.statement, signature, credDevice, null)
        }
        val refused = cred["commits"]["grants_refused"].arr()
        eq(refused.size, 4)
        for (g in refused) {
            val to = CredDevice(g["device_id"].s(), unhex(g["device_pub"].s()))
            eq(credCode { credGrantRequest(log, "mgr-1", credKeyToGrantOf(g["grant"]), credKeyOf(g), to) },
                Pair(g["class"].s(), g["reason"].s()), g["about"].s())
        }
        // A signer a reader refuses signs no grant.
        val g0 = grants[0]
        eq(credCode { credGrantRequest(log, "viewer-1", credKeyToGrantOf(g0["grant"]), credKeyOf(g0), credDevice) }.first, "signer_not_manager")
        // The keys a committed directory pins; never from one the app didn't verify.
        val held = cred["commits"]["held"]
        eq(held["keys"].arr().size, 5)
        for (k in held["keys"].arr()) {
            fun get() = k["scope"]?.let {
                credKeyToGrantScope(log, credStartFloor, credSigned(held["directory"]), credKeyOf(cred["commits"]["index"]), credScopeOf(it))
            } ?: credKeyToGrantIndex(log, credStartFloor, credSigned(held["directory"]))
            if (k["expect"] != null) eq(get(), credKeyToGrantOf(k["expect"]), Json.write(k))
            else eq(credCode { get() }, Pair(k["class"].s(), k["reason"].s()), Json.write(k))
        }
        val forged = credSigned(held["directory"]).also { it.signature[9] = (it.signature[9].toInt() xor 1).toByte() }
        eq(credCode { credKeyToGrantIndex(log, credStartFloor, forged) }.first, "bad_signature")
    }
    check("credentials: who holds which key, and what a list's change calls for") {
        val h = cred["holders"]
        fun view(j: Any?) = CredListView(credStrings(j["hosts"]),
            j["groups"].arr().map { CredLiveGroup(it["group_id"].s(), credStrings(it["hosts"]), credStrings(it["repos"])) })
        val good = view(h["called_for"][0]["view"])
        eq(h["invalid"].arr().size, 10)
        for (c in h["invalid"].arr()) {
            val refusal = Pair("malformed", c["reason"].s())
            eq(credCode { credKeysCalledFor(view(c), emptyList()) }, refusal, Json.write(c))
            // As either side of a change, too.
            eq(credCode { credChangeCallsFor(good, view(c), emptyList()) }, refusal, Json.write(c))
            eq(credCode { credChangeCallsFor(view(c), good, emptyList()) }, refusal, Json.write(c))
        }
        eq(h["called_for"].arr().size, 4)
        for (c in h["called_for"].arr()) {
            eq(credKeysCalledFor(view(c["view"]), credScopesOf(c["scopes"])),
                c["expect"].arr().map { CredHostKeys(it["host_id"].s(), credScopesOf(it["scopes"])) }, c["about"].s())
        }
        eq(h["changes"].arr().size, 6)
        for (c in h["changes"].arr()) {
            val e = c["expect"]
            eq(credChangeCallsFor(view(c["before"]), view(c["after"]), credScopesOf(c["scopes"])),
                CredKeyChanges(e["index_key"] as Boolean, credScopesOf(e["new_keys"]), credScopesOf(e["deleted"])), c["name"].s())
        }
    }

    // The host lock statement over designs/protocol/fixtures/credentials/
    // host-lock-v1.json (designs/credentials.md, "Lock by hand, and the off
    // switch"), against the credentials vectors' device list: the statement
    // read strictly, a manager's HostLockRequest (the host's previous
    // statement passed as a Station gave it, a CredSigned or null; its
    // counter, the confirmation the core says it asks and the purpose its
    // signRequest() carries), the synchronous signer, and the three
    // verifiers (a Station's, a custodian's, the host's own), every refusal
    // by class and reason. JDK ECDSA is randomized, so its signatures verify
    // (the RFC 6979 ones are the vectors' own).
    val hl = Json.parse(File(File(dir, "credentials"), "host-lock-v1.json").readText())
    fun hlFrozen() = credLog().also { frozen ->
        val n = credList["now"]
        frozen.extend(listOf(Json.write(credList["fork"])), HostClock(n["wall_ms"].l().toULong(), n["mono_ms"].l().toULong(), n["boot_id"].s()))
        eq(frozen.frozen() != null, true, "the fork freezes the list")
    }
    // The vectors' signers as the app's provider.
    fun hlManagers() = JdkKeys().also { keys ->
        for (m in hl["inputs"]["signers"].arr()) {
            if (m["alg"] == "p256") keys.addP256(m["device_id"].s(), unhex(m["secret"].s()), unhex(m["pub"].s()))
            else keys.addEd25519(m["device_id"].s(), unhex(m["secret"].s()), unhex(m["pub"].s()))
        }
    }
    fun hlRefusal(c: Any?) = Pair(c["class"].s(), c["reason"].s())
    check("host lock: statements read strictly, and refused by every function that takes one") {
        val log = credLog()
        eq(hl["statements"].arr().size, 10)
        for (c in hl["statements"].arr()) {
            eq(hostLockParse(unhex(c["statement"].s())),
                HostLock(c["account"].s(), c["signer"].s(), c["host_id"].s(), c["counter"].s().toULong(),
                    c["locked"] as Boolean, c["auto"] as Boolean, c["time"].s().toULong()),
                c["name"].s())
        }
        eq(hl["parse_refused"].arr().size, 28)
        for (c in hl["parse_refused"].arr()) {
            val statement = unhex(c["statement"].s())
            val expect = hlRefusal(c)
            eq(credCode { hostLockParse(statement) }, expect, c["name"].s())
            eq(credCode { verifyHostLock(log, statement, ByteArray(64), 0uL) }, expect, c["name"].s())
            eq(credCode { verifyHostLockForCustodian(log, statement, ByteArray(64), 0uL) }, expect, c["name"].s())
            eq(credCode { verifyHostLockForHost(log, statement, ByteArray(64), "dev-1", 0uL) }, expect, c["name"].s())
            val previous = CredSigned(statement, ByteArray(64))
            eq(credCode { HostLockRequest(log, "mgr-1", "dev-1", true, true, 1uL, previous, "mgr-1") }, expect, c["name"].s())
        }
    }
    check("host lock: a manager's request sets the counter and says its confirmation (routine, or fresh toward access)") {
        val log = credLog()
        val frozen = hlFrozen()
        val managers = hlManagers()
        eq(hl["requests"].arr().size, 89)
        var routine = 0
        var fresh = 0
        var refused = 0
        // After a previous statement that can't be checked (its signer isn't
        // a current manager): how many asked the fresh confirmation, how
        // many none.
        val unchecked = intArrayOf(0, 0)
        for (c in hl["requests"].arr()) {
            val name = c["name"].s()
            val list = if (c["frozen"] == true) frozen else log
            val signer = c["signer"].s()
            val locked = c["locked"] as Boolean
            val auto = c["auto"] as Boolean
            val time = c["time"].s().toULong()
            // The previous statement, passed through as a Station gave it.
            val previous = c["previous"]?.let { credSigned(it) }
            fun build() = HostLockRequest(list, signer, c["host_id"].s(), locked, auto, time, previous, signer)
            val e = c["expect"]
            if (e.obj().containsKey("class")) {
                eq(credCode { build() }, hlRefusal(e), name)
                refused++
                continue
            }
            val request = build()
            // The confirmation, and the purpose the key is asked with.
            val isFresh = e["confirmation"].s() == "fresh"
            eq(request.confirmation(), if (isFresh) CredConfirmation.FRESH else CredConfirmation.ROUTINE, name)
            if (isFresh) fresh++ else routine++
            val sr = request.signRequest()
            eq(sr.purpose, if (isFresh) SigningPurpose.HOST_LOCK else SigningPurpose.HOST_LOCK_ROUTINE, name)
            eq(sr.freshConfirmation, isFresh, name)
            eq(sr.keyId, signer, name)
            eq(sr.label, "atem-host-lock-v1")
            eq(sr.bodyJson, null, "no body")
            eq(hex(sr.input), e["statement"].s(), "the statement is the input")
            // The statement: the counter set, the fields as asked.
            eq(hex(request.statementBytes()), e["statement"].s(), name)
            val lock = request.statement()
            eq(lock, HostLock(hl["inputs"]["account"].s(), signer, c["host_id"].s(), e["counter"].s().toULong(), locked, auto, time), name)
            eq(hostLockParse(request.statementBytes()), lock, name)
            // The vectors' signature, which a Station takes; and signed at
            // once, the provider asked exactly that request.
            val signature = unhex(e["signature"].s())
            eq(hex(request.finish(signature)), e["signature"].s(), name)
            eq(verifyHostLock(list, request.statementBytes(), signature, lock.counter - 1uL), lock, name)
            val asked = managers.requests.size
            val synced = signHostLock(managers, request)
            eq(managers.requests.size, asked + 1, name)
            eq(managers.requests[asked].purpose, sr.purpose, name)
            eq(managers.requests[asked].freshConfirmation, isFresh, name)
            eq(hex(managers.requests[asked].input), e["statement"].s(), name)
            eq(verifyHostLock(list, request.statementBytes(), synced, lock.counter - 1uL), lock, name)
            // A custodian that saw the previous statement takes it, and
            // again once seen.
            for (seen in listOf(lock.counter - 1uL, lock.counter)) {
                eq(verifyHostLockForCustodian(list, request.statementBytes(), signature, seen), lock, name)
            }
            if (previous == null) {
                eq(Pair(lock.counter, isFresh), Pair(1uL, false), name)
                continue
            }
            val beforeCounter = hostLockParse(previous.statement).counter
            eq(lock.counter, beforeCounter + 1uL, name)
            // One a custodian can't check leaves only `locked` set with
            // `auto` clear routine.
            val cantBeChecked = try {
                verifyHostLockForCustodian(list, previous.statement, previous.signature, beforeCounter)
                null
            } catch (e: AtemException.Credential) {
                e.code
            }
            if (cantBeChecked != null) {
                eq(cantBeChecked, "signer_not_manager", name)
                eq(!isFresh, locked && !auto, name)
                unchecked[if (isFresh) 0 else 1]++
            }
        }
        eq(listOf(routine, fresh, refused), listOf(25, 23, 41))
        eq(unchecked.toList(), listOf(14, 7))
        // finish takes only the signer's signature over the held statement.
        val request = HostLockRequest(log, "mgr-1", "dev-1", false, true, 7uL, null, "mgr-1")
        eq(credCode { request.finish(ByteArray(63)) }, Pair("bad_signature", "a signature is 64 bytes"))
        val other = HostLockRequest(log, "mgr-1", "dev-1", false, true, 7uL, null, "mgr-old")
        eq(credCode { signHostLock(managers, other) }.first, "bad_signature")
    }
    check("host lock: a Station verifies, each refusal by its class and reason") {
        val log = credLog()
        val frozen = hlFrozen()
        eq(hl["verify"].arr().size, 40)
        var accepted = 0
        for (c in hl["verify"].arr()) {
            val statement = unhex(c["statement"].s())
            fun verify() = verifyHostLock(if (c["frozen"] == true) frozen else log, statement, unhex(c["signature"].s()), c["held_counter"].s().toULong())
            if (c["expect"]["accepted"] == true) {
                eq(verify(), hostLockParse(statement), c["name"].s())
                accepted++
            } else {
                eq(credCode { verify() }, hlRefusal(c["expect"]), c["name"].s())
            }
        }
        eq(accepted, 8)
    }
    check("host lock: a custodian verifies the statement it read, its counter not below the highest it has seen") {
        val log = credLog()
        val frozen = hlFrozen()
        eq(hl["verify_for_custodian"].arr().size, 42)
        var accepted = 0
        var again = 0
        for (c in hl["verify_for_custodian"].arr()) {
            val statement = unhex(c["statement"].s())
            val seen = c["highest_seen"].s().toULong()
            fun verify() = verifyHostLockForCustodian(if (c["frozen"] == true) frozen else log, statement, unhex(c["signature"].s()), seen)
            if (c["expect"]["accepted"] == true) {
                val lock = verify()
                eq(lock, hostLockParse(statement), c["name"].s())
                eq(lock.counter >= seen, true, c["name"].s())
                if (lock.counter == seen) again++
                accepted++
            } else {
                eq(credCode { verify() }, hlRefusal(c["expect"]), c["name"].s())
            }
        }
        // Two of them the statement the custodian saw already, read again.
        eq(listOf(accepted, again), listOf(11, 2))
    }
    check("host lock: the host verifies its own, a past manager's only when it takes access away, on a frozen list too") {
        val log = credLog()
        val frozen = hlFrozen()
        eq(hl["verify_for_host"].arr().size, 48)
        var accepted = 0
        // On a frozen list: accepted, and refused by another code than
        // list_frozen.
        val onFrozen = intArrayOf(0, 0)
        for (c in hl["verify_for_host"].arr()) {
            val statement = unhex(c["statement"].s())
            val isFrozen = c["frozen"] == true
            fun verify() = verifyHostLockForHost(if (isFrozen) frozen else log, statement, unhex(c["signature"].s()),
                c["host_id"].s(), c["applied_counter"].s().toULong())
            if (c["expect"]["accepted"] == true) {
                eq(verify(), hostLockParse(statement), c["name"].s())
                accepted++
                if (isFrozen) onFrozen[0]++
            } else {
                eq(credCode { verify() }, hlRefusal(c["expect"]), c["name"].s())
                eq(c["expect"]["class"].s() != "list_frozen", true, c["name"].s())
                if (isFrozen) onFrozen[1]++
            }
        }
        eq(accepted, 13)
        eq(onFrozen.toList(), listOf(3, 8))
    }

    // The owner's commands over designs/protocol/fixtures/session/
    // commands-v1.json (session-v1 R9.19), against the credentials vectors'
    // device list and signers: the statement read strictly, a device's
    // CommandRequest (its bytes, the fresh confirmation it asks, its finish
    // and the synchronous signer), what the builder refuses before the person
    // is asked, a text's problem, and each message a host sends, read or
    // refused with why.
    val cmd = Json.parse(File(File(dir, "session"), "commands-v1.json").readText())
    fun cmdStatement(f: Any?) = CommandStatement(f["account"].s(), f["signer"].s(), f["host_id"].s(), f["channel_id"].s(),
        f["age_ms"].l().toULong(), f["run_id"].s(),
        if (f["kind"] == "on") null else CommandRunStatement(f["session_id"].s(), f["process_gen"].s(), f["text"].s(), f["kind"] == "chat"))
    check("commands: each statement read, signed with a fresh confirmation and finished, or refused with why") {
        val log = credLog()
        val signers = hlManagers()
        eq(cmd["statements"].arr().size, 13)
        for (c in cmd["statements"].arr()) {
            val name = c["name"].s()
            val statement = cmdStatement(c["fields"])
            eq(commandStatementRead(unhex(c["statement"].s())), statement, name)
            val request = CommandRequest(log, statement, statement.signer)
            eq(request.statement(), statement, name)
            eq(hex(request.statementBytes()), c["statement"], name)
            val sr = request.signRequest()
            eq(listOf(sr.keyId, sr.purpose, sr.freshConfirmation, sr.label, hex(sr.input), sr.bodyJson),
                listOf(statement.signer, SigningPurpose.COMMAND, true, "atem-command-v1", c["statement"], null), name)
            val signed = request.finish(unhex(c["signature"].s()))
            eq(listOf(hex(signed.statement), hex(signed.signature)), listOf(c["statement"], c["signature"]), name)
            // JDK ECDSA is randomized: what it signs verifies.
            val asked = signers.requests.size
            val synced = signCommand(signers, request)
            eq(hex(request.finish(synced.signature).signature), hex(synced.signature), name)
            eq(listOf(signers.requests.size, signers.requests[asked].purpose), listOf(asked + 1, SigningPurpose.COMMAND), name)
            throwsCode("bad_signature") { request.finish(ByteArray(64) { 1 }) }
            throwsCode("bad_signature") { signCommand(signers, CommandRequest(log, statement, "mgr-old")) }
        }
        eq(cmd["parse_refused"].arr().size, 57)
        for (c in cmd["parse_refused"].arr()) refusedFor(c["why"].s(), c["name"].s()) { commandStatementRead(unhex(c["statement"].s())) }
        val frozen = hlFrozen()
        eq(cmd["requests_refused"].arr().size, 18)
        for (c in cmd["requests_refused"].arr()) {
            val refused = try {
                CommandRequest(if (c["frozen"] == true) frozen else log, cmdStatement(c["fields"]), "k")
                null
            } catch (e: AtemException.Request) {
                e.detail
            }
            eq(refused, c["detail"], c["name"].s())
        }
        eq(cmd["texts"].arr().size, 164)
        for (c in cmd["texts"].arr()) eq(commandTextProblem(c["text"].s())?.name?.lowercase(), c["problem"], c["name"].s())
        eq(cmd["chat_texts"].arr().size, 31)
        for (c in cmd["chat_texts"].arr()) eq(isChatCommand(c["text"].s()), c["chat"], c["name"].s())
        // A `!` command's two calls on a connection.
        val ask: (ClientConnection, MembershipLog, String, String, ULong) -> CommandRequest = ClientConnection::chatCommandRequest
        val submit: (ClientConnection, CredSigned, ULong) -> Outgoing = ClientConnection::submitChatCommand
        check(ask != submit)
    }
    check("commands: each message a host sends, read or refused with why") {
        fun run(r: Any?) = CommandRun(r["run_id"].s(), r["device_id"].s(), r["text"].s(), r["started_at"].l().toULong(),
            r["ended_at"]?.l()?.toULong(), r["elapsed_ms"].l().toULong(), CommandRunState.valueOf(r["state"].s().uppercase()),
            r["exit_code"]?.l()?.toUByte(), r["size"].l().toULong())
        eq(cmd["read"].arr().size, 17)
        for (c in cmd["read"].arr()) {
            val d = c["message"]["data"]
            val want = when (d["op"].s()) {
                "commands" -> CommandMessage.Commands(d["re"]?.s(), d["on"] as Boolean)
                "command" -> CommandMessage.Command(d["re"]?.s(), d["session_id"].s(), run(d["run"]))
                "command_runs" -> CommandMessage.CommandRuns(d["re"].s(), d["session_id"]?.s(), d["runs"].arr().map { run(it) })
                else -> CommandMessage.CommandText(d["re"].s(), d["run_id"].s(), d["from"].l().toULong(), d["text"].s(), d["next"].l().toULong())
            }
            eq(commandMessageRead(Json.write(c["message"])), want, c["name"].s())
        }
        eq(cmd["refused"].arr().size, 39)
        for (c in cmd["refused"].arr()) refusedFor(c["why"].s(), c["name"].s()) { commandMessageRead(Json.write(c["message"])) }
        for (c in cmd["requests"].arr()) refusedFor("op", c["name"].s()) { commandMessageRead(Json.write(c["message"])) }
        eq(cmd["not_strict"].arr().size, 4)
        for (c in cmd["not_strict"].arr()) throwsCode("not_strict_json") { commandMessageRead(c["message_json"].s()) }
    }

    // Unlock custody (#234) over designs/protocol/fixtures/custody/
    // custody-v1.json, r9-vectors-push-hint's unlock part and
    // r9-vectors-station-calls' custody section: the custodians at every
    // head, every object's read and derived values, every read in the two
    // phases (the JDK's HPKE open between them) and through the provider,
    // the bridges, the Station's put check and deletions, the request
    // checks with each refusal's denial, the release logs, the grants and
    // the host's grant checks, a custodian's grant (purpose UnlockGrant,
    // finished after the prompt), the frames, the hints and the ops.
    val cust = Json.parse(File(File(dir, "custody"), "custody-v1.json").readText())
    val custKeys = cust["inputs"]["keys"]
    val custChain = cust["chain"].arr().map { Json.write(it["entry"]) }
    val custLogs = (1..custChain.size).associateWith {
        MembershipLog.verify(cust["inputs"]["account_id"].s(), cust["inputs"]["genesis_hash"].s(),
            custChain.subList(0, it), HostClock(1793264500000uL, 1000uL, "boot-1"))
    }
    fun custLog(head: Any?) = custLogs.getValue((head as Long).toInt())
    val custObjects = cust["objects"].arr().associate { it["name"].s() to Json.write(it["object"]) }
    val custDetails = cust["objects"].arr().associate { it["name"].s() to it["details"] }
    val custJdk = JdkKeys()
    for ((name, k) in custKeys.obj()) {
        if (k["auth_secret"] != null) {
            if (k["auth_alg"] == "p256") custJdk.addP256(name, unhex(k["auth_secret"].s()), unhex(k["auth_pub"].s()))
            else custJdk.addEd25519(name, unhex(k["auth_secret"].s()), unhex(k["auth_pub"].s()))
            custJdk.addX25519("$name/enc", unhex(k["enc_secret"].s()), unhex(k["enc_pub"].s()))
        }
    }
    custJdk.addX25519("E", unhex(custKeys["E"]["secret"].s()), unhex(custKeys["E"]["pub"].s()))
    fun custodyCode(f: () -> Unit): Triple<String, String, UnlockDenied?> {
        try {
            f()
        } catch (e: AtemException.Custody) {
            return Triple(e.code, e.detail, e.denied)
        }
        throw AssertionError("expected a custody refusal")
    }
    fun custFloor(v: Any?): CustodyFloor? = if (v == null) null else
        CustodyFloor(v["host_trust_gen"].l().toULong(), v["epoch"].l().toULong(), v["body_hash"].s())
    fun floorJson(f: CustodyFloor) = mapOf("host_trust_gen" to f.hostTrustGen.toLong(), "epoch" to f.epoch.toLong(), "body_hash" to f.bodyHash)
    fun custRequest(name: String) = cust["requests"].arr().first { it["name"] == name }
    fun custGrant(name: String) = cust["grants"].arr().first { it["name"] == name }
    fun grantWire(v: Any?) = unlockGrantFromJson(Json.write(v))
    val checkNow = 1793264160000uL
    check("custody: the custodians and standings at every head") {
        for ((head, log) in custLogs) {
            eq(log.head().hash, cust["heads"][head.toString()]["hash"], "head $head")
            val want = cust["custodians"].obj()[head.toString()] ?: continue
            eq(custodyCustodians(log).map { it.deviceId }, want, "custodians at $head")
        }
        eq(custodyStanding(custLogs.getValue(13), "dev-desk"), CustodyStanding.NOT_P256)
        eq(custodyStanding(custLogs.getValue(13), "dev-newmac"), CustodyStanding.CUSTODIAN)
        eq(custodyReadLabel(), "astation-custody-read-v1")
        eq(rowsRequestLabel(), "astation-rows-request-v1")
        eq(hostUnlockedLabel(), "astation-host-unlocked-v1")
    }
    check("custody: every object reads with its derived values") {
        var read = 0
        for ((name, d) in custDetails) {
            if (d.obj().isEmpty() || name == "plaintext-31") {
                eq(custodyCode { custodyParse(custObjects.getValue(name)) }.first, "malformed", name)
                continue
            }
            read++
            val info = custodyParse(custObjects.getValue(name))
            eq(info.jcs, d["jcs"], "$name: jcs")
            eq(hex(signedObjectInfo(custObjects.getValue(name)).signingInput) == d["signing_input"],
                name != "edited-after-signing" && name != "push-hint-label", "$name: signing input")
            val sealInfo = hex(custodySealInfo(info.body.rotation, info.body.custodian))
            eq(sealInfo == d["info"], name != "other-info" && name != "edited-after-signing", "$name: info")
            eq(custodyKeyCheck(info.body.rotation, unhex(d["storage_key"].s())) == info.body.keyCheck,
                name != "key-check-other" && name != "edited-after-signing", "$name: key_check")
            eq(custodySealedHash(info.enc, info.ct) == info.body.sealedHash, name != "sealed-hash-other", "$name: sealed_hash")
            eq(custodySlotOf(custObjects.getValue(name)), CustodySlot(info.body.rotation.hostId, info.body.custodian.deviceId))
        }
        eq(read, 32)
    }
    check("custody: every read in two phases and through the provider") {
        var accepted = 0
        for (c in cust["reads"].arr()) {
            val name = c["name"].s()
            val reader = c["reader"].s()
            val log = custLog(c["head"])
            val floor = custFloor(c["floor"])
            val now = custodianNow(c["custodian_now"].l().toULong(), 0uL)
            val obj = custObjects.getValue(c["object"].s())
            val expect = c["expect"]
            val phased = try {
                val checked = custodyCheckCopy(log, obj, reader, floor, now)
                val opened = try {
                    custJdk.hpkeOpen("$reader/enc", checked.enc(), checked.ct(), checked.info(), ByteArray(0))
                } catch (e: ProviderException.OpenFailed) {
                    null
                }
                Result.success(checked.finishOpen(opened))
            } catch (e: AtemException.Custody) {
                Result.failure<CustodyOpened>(e)
            }
            val through = try {
                Result.success(custodyReadCopy(custJdk, log, obj, reader, floor, now, "$reader/enc"))
            } catch (e: AtemException.Custody) {
                Result.failure<CustodyOpened>(e)
            }
            for (got in listOf(phased, through)) {
                val opened = got.getOrNull()
                if (opened != null) {
                    eq(expect["outcome"], "accepted", name)
                    eq(hex(opened.storageKey), expect["storage_key"], name)
                    eq(floorJson(opened.floor), expect["floor_after"], name)
                } else {
                    eq((got.exceptionOrNull() as AtemException.Custody).code, expect["outcome"], name)
                }
            }
            if (phased.isSuccess) accepted++
        }
        eq(accepted, 10)
        val first = cust["reads"][0]
        eq(custodyCode { custodyReadCopy(custJdk, custLog(first["head"]), custObjects.getValue(first["object"].s()), "dev-mac", null,
            first["custodian_now"].l().toULong(), "no such key") }.first, "unavailable")
    }
    check("custody: every bridge") {
        val now = cust["reads"][0]["custodian_now"].l().toULong()
        for (c in cust["bridges"].arr()) {
            val expect = c["expect"]
            try {
                val floor = custodyCheckBridge(custLog(c["head"]), custObjects.getValue(c["object"].s()), c["handing"].s(),
                    c["receiver"].s(), null, now, unhex(c["storage_key"].s()))
                eq(expect["outcome"], "accepted", c["name"].s())
                eq(floorJson(floor), expect["floor_after"], c["name"].s())
            } catch (e: AtemException.Custody) {
                eq(e.code, expect["outcome"], c["name"].s())
            }
        }
    }
    check("custody: every Station sequence, and what the Station keeps") {
        var puts = 0
        val outcomes = HashSet<String>()
        for (seq in cust["station"].arr()) {
            // The Station's slots hold bytes, as the core takes them.
            val slots = LinkedHashMap<CustodySlot, ByteArray>()
            for (step in seq["steps"].arr()) {
                val log = custLog(step["head"])
                slots.entries.removeIf { !custodyStationKeeps(it.key, it.value, log) }
                val obj = custObjects.getValue(step["put"].s())
                val answer = custodyPutCheck(obj, step["link_host"].s(), log, custodySlotOf(obj)?.let { slots[it] })
                if (answer.outcome == "stored") slots[answer.slot!!] = obj.toByteArray(Charsets.UTF_8)
                val expect = step["expect"]
                val stored = answer.stored?.toString(Charsets.UTF_8)
                eq(answer.outcome, expect["outcome"], "${seq["name"]} $puts")
                eq(stored, expect["stored"]?.let { custObjects.getValue(it.s()) }, "${seq["name"]} $puts")
                val frame = relayCustodyPutAnswer("5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d", answer)
                eq(frame, relayCustodyPutResult("5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d", answer.outcome, stored))
                eq(relayDecodeToHost(frame), RelayToHost.CustodyPutResult("5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d", answer.outcome, stored))
                outcomes.add(answer.outcome)
                puts++
            }
        }
        eq(puts, 38)
        eq(outcomes.size, 15)
        for (c in cust["station_keeps"].arr()) {
            val obj = custObjects.getValue(c["copy"].s())
            val slot = custodySlotOf(obj)!!
            for ((head, kept) in c["kept_at"].obj()) {
                eq(custodyStationKeeps(slot, obj.toByteArray(Charsets.UTF_8), custLogs.getValue(head.toInt())), kept, "${c["copy"]} at $head")
            }
        }
        // A slot whose bytes aren't UTF-8 counts as empty: the put replaces it.
        val garbage = byteArrayOf(0xff.toByte(), 0xfe.toByte(), 0x7b, 0x80.toByte())
        val replaced = custodyPutCheck(custObjects.getValue("e1-dev-mac"), "host-a", custLogs.getValue(6), garbage)
        eq(replaced.outcome, "stored")
        eq(replaced.slotUnreadable, true)
    }
    check("custody: the custody file's unlock hints") {
        val at7 = custLogs.getValue(7)
        val book = PushHintBook()
        val opens = ArrayList<String>()
        for (c in cust["unlock_hints"].arr()) {
            val json = Json.write(c["object"])
            val created = c["object"]["body"]["created_at"].l().toULong()
            verifyUnlockHint(json, at7, created, PushVerifier.RELAY)
            val hint = verifyUnlockHint(json, at7, created, PushVerifier.CLIENT)
            hint.checkSealed()
            eq(hex(signedObjectInfo(json).signingInput), c["details"]["signing_input"])
            eq(hint.unlock().unlockId, c["object"]["body"]["unlock_id"])
            eq(book.offerUnlock(hint), HintOffer.ACCEPTED)
            when (val state = hint.state()) {
                is UnlockHintStateInfo.Open -> {
                    val plain = hint.open(custJdk, "${state.deviceId}/enc", state.deviceId)
                    eq("{\"request_hash\":\"${plain.requestHash}\"}", c["details"]["plain_jcs"])
                    opens.add(state.deviceId)
                }
                is UnlockHintStateInfo.Resolved -> {
                    eq(state.reason, UnlockReason.GRANTED)
                    eq(book.isUnlockResolved(hint.unlock()), true)
                }
            }
        }
        eq(opens, custodyCustodians(at7).map { it.deviceId })
    }
    check("custody: the requests and every request check (its denial)") {
        for (r in cust["requests"].arr()) {
            val statement = unhex(r["statement"].s())
            eq(unlockRequestHash(statement), r["request_hash"])
            eq(unlockRequestParse(statement).ticket, "")
        }
        for (c in cust["request_checks"].arr()) {
            val name = c["name"].s()
            val r = custRequest(c["request"].s())
            val mode = if (c["mode"].s() == "prompt") UnlockMode.PROMPT else UnlockMode.STALE
            val now = custodianNow(c["custodian_wall"].l().toULong(), c["custodian_high_water"].l().toULong())
            val expect = c["expect"]
            try {
                val checked = unlockCheckRequest(custLog(c["head"]), c["custodian"].s(), custObjects.getValue(c["held"].s()),
                    unhex(r["statement"].s()), unhex(r["signature"].s()), now, mode)
                val verdict = checked.verdict()
                eq(when (verdict) {
                    is UnlockVerdict.Prompt -> "prompt"
                    is UnlockVerdict.StaleKeyPrompt -> "stale_key_prompt"
                    is UnlockVerdict.AutoRelease -> "auto_release"
                }, expect["outcome"], name)
                eq(checked.confirmations().map { if (it == UnlockConfirmation.FRESH) "fresh" else "stale_key" }, expect["confirmations"], name)
                if (verdict is UnlockVerdict.StaleKeyPrompt) {
                    eq(verdict.staleKey.days.toLong(), expect["days"], name)
                    eq(verdict.staleKey.host, expect["host"], name)
                    eq(verdict.staleKey.date, expect["date"], name)
                    eq(verdict.staleKey.text, expect["text"], name)
                }
            } catch (e: AtemException.Custody) {
                eq(e.code, expect["outcome"], name)
                val denied = e.denied ?: throw AssertionError("$name: a denial")
                eq(denied.reason, e.detail, name)
                val held = expect["held"]
                eq(denied.held, held?.let { UnlockHeldKid(it["storage_kid"].s(), it["epoch"].l().toULong()) }, name)
                unlockAnswerMessage("aaaaaaaa-0000-4000-8000-0000000000d3", "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b",
                    UnlockAnswerBody.Denied(denied))
            }
        }
    }
    check("custody: the release logs") {
        for (c in cust["release_logs"].arr()) {
            val log = c["log"].arr().map {
                UnlockReleased(it["host_trust_gen"].l().toULong(), it["epoch"].l().toULong(), it["storage_kid"].s(),
                    it["created_at"].l().toULong(), it["released_at"].l().toULong())
            }
            val alarm = unlockReleaseAlarm(log, custObjects.getValue(c["read"].s()))
            val expect = c["expect"]
            eq(alarm != null, expect["alarm"], c["name"].s())
            if (alarm != null) {
                eq(alarm.released, expect["released"], c["name"].s())
                eq(alarm.text, expect["text"], c["name"].s())
            }
        }
    }
    check("custody: every grant's wire and statement, and every grant check") {
        for (g in cust["grants"].arr()) {
            val name = g["name"].s()
            val d = g["details"]
            val wire = grantWire(g["wire"])
            eq(hex(wire.statement), d["statement"], name)
            eq(hex(wire.encappedKey), d["encapped_key"], name)
            eq(Json.parse(unlockGrantToJson(wire)), g["wire"], name)
            try {
                eq(unlockGrantParse(wire.statement).sealedHash == d["sealed_hash"], name != "other-sealed-hash", name)
            } catch (e: AtemException.Custody) {
                eq(name == "v1" || name == "extra-field", true, name)
                eq(e.code, "malformed", name)
            }
        }
        for (c in cust["grant_checks"].arr()) {
            val name = c["name"].s()
            val expect = c["expect"]
            try {
                val checked = unlockCheckGrant(custLog(c["host_head"]), grantWire(custGrant(c["grant"].s())["wire"]),
                    unhex(custRequest(c["request"].s())["statement"].s()), "acct-test-1", "host-a")
                val opened = custJdk.hpkeOpen("E", checked.encappedKey(), checked.ciphertext(), checked.info(), ByteArray(0))
                eq(hex(checked.finishOpen(opened)), expect["storage_key"], name)
                eq(expect["outcome"], "accepted", name)
            } catch (e: AtemException.Custody) {
                eq(e.code, expect["outcome"], name)
            }
        }
    }
    check("custody: a custodian's grant (purpose UnlockGrant, finished after the prompt)") {
        val r = custRequest("for-epoch-2")
        val statement = unhex(r["statement"].s())
        val at7 = custLogs.getValue(7)
        val clock = object : CustodianClock {
            override fun nowMs(): ULong = checkNow
        }
        for (custodian in listOf("dev-mac", "dev-phone")) {
            val checked = unlockCheckRequest(at7, custodian, custObjects.getValue("e2-$custodian"), statement,
                unhex(r["signature"].s()), checkNow, UnlockMode.PROMPT)
            val request = UnlockGrantRequest(at7, checked, ByteArray(32) { 0xf2.toByte() }, checkNow, custodian)
            val sr = request.signRequest()
            eq(sr.purpose, SigningPurpose.UNLOCK_GRANT, "purpose")
            eq(sr.freshConfirmation, true, "a fresh confirmation")
            eq(sr.label, "atem-unlock-grant-v2")
            eq(hex(sr.input), hex(request.statementBytes()))
            eq(Json.parse(sr.bodyJson!!)["confirmations"], listOf("fresh"))
            eq(request.confirmations(), listOf(UnlockConfirmation.FRESH))
            eq(custodyCode { request.finish(custJdk.sign(sr), listOf(), at7, checkNow) }.first, "confirmations")
            val (code, _, denied) = custodyCode { request.finish(custJdk.sign(sr), listOf(UnlockConfirmation.FRESH), at7, checkNow + 310000uL) }
            eq(code, "time")
            eq(denied?.code, UnlockDeniedCode.TIME)
            val wire = signUnlockGrant(custJdk, request, listOf(UnlockConfirmation.FRESH), at7, clock)
            val accepted = unlockCheckGrant(at7, wire, statement, "acct-test-1", "host-a")
            eq(accepted.signer(), custodian)
            val opened = custJdk.hpkeOpen("E", accepted.encappedKey(), accepted.ciphertext(), accepted.info(), ByteArray(0))
            eq(hex(accepted.finishOpen(opened)), "f2".repeat(32))
            // Built from the vector's ikm_e and finished with its signature.
            val g = custGrant("by-$custodian")
            val again = UnlockGrantRequest.withIkm(at7, checked, ByteArray(32) { 0xf2.toByte() }, checkNow, custodian,
                unhex(g["details"]["ikm_e"].s()))
            eq(Json.parse(unlockGrantToJson(again.finish(unhex(g["details"]["signature"].s()), listOf(UnlockConfirmation.FRESH),
                at7, checkNow))), g["wire"])
        }
        eq(custJdk.requests.any { it.purpose == SigningPurpose.UNLOCK_GRANT && it.bodyJson != null }, true)
    }
    check("custody: the custody_put frames") {
        val frames = load("r9-vectors-station-calls")["custody"]
        for (c in frames["calls"].arr()) {
            val f = c["fields"]
            val wire = c["wire"].s()
            if (c["op"] == "custody_put") {
                eq(relayCustodyPut(f["request_id"].s(), Json.write(f["object"])), wire, c["name"].s())
                val read = relayDecodeToStation(wire) as RelayToStation.CustodyPut
                eq(Json.parse(read.objectJson), f["object"], c["name"].s())
                throwsCode("wrong_message") { relayDecodeToHost(wire) }
            } else {
                eq(relayCustodyPutResult(f["request_id"].s(), f["outcome"].s(), f["stored"]?.let { Json.write(it) }), wire, c["name"].s())
                val read = relayDecodeToHost(wire) as RelayToHost.CustodyPutResult
                eq(read.outcome, f["outcome"], c["name"].s())
                eq(read.storedJson?.let { Json.parse(it) }, f["stored"], c["name"].s())
                throwsCode("wrong_message") { relayDecodeToStation(wire) }
            }
        }
        for (c in frames["invalid"].arr()) {
            val wire = c["wire"]?.s() ?: (c["wire_fill"]["prefix"].s() + c["wire_fill"]["fill"].s().repeat(c["wire_fill"]["count"].l().toInt()) + c["wire_fill"]["suffix"].s())
            throwsCode(c["code"].s()) { if (c["reader"] == "to_station") relayDecodeToStation(wire) else relayDecodeToHost(wire) }
        }
        for (c in frames["matching"].arr()) {
            for ((put, want) in c["calls"].arr().zip(c["verdicts"].arr())) {
                eq(if (relayCustodyPutResultAnswers(put.s(), c["result"].s())) "answers" else "request_id", want, c["name"].s())
            }
        }
    }
    check("unlock hints: verify, open, acks, refusals, sequences and the other kinds") {
        val hints = push["unlock_requested"].arr()
        val details = push["unlock_requested_details"].arr()
        val nowU = push["verifier_now"].l().toULong()
        val unlockKeys = JdkKeys()
        for (device in listOf("dev-mac", "dev-phone")) {
            unlockKeys.addX25519("$device/enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
        }
        val acks = ArrayList<String>()
        for ((i, h) in hints.withIndex()) {
            val hint = verifyUnlockHint(Json.write(h), logL(), nowU, PushVerifier.CLIENT)
            verifyUnlockHint(Json.write(h), logL(), nowU, PushVerifier.RELAY)
            hint.checkSealed()
            eq(Json.parse(hint.ackJson()), push["unlock_requested_acks"][i])
            acks.add(hint.ackJson())
            val state = hint.state()
            if (state is UnlockHintStateInfo.Open) {
                val plain = hint.open(unlockKeys, "${state.deviceId}/enc", state.deviceId)
                eq("{\"request_hash\":\"${plain.requestHash}\"}", details[i]["plain_jcs"])
                val other = if (state.deviceId == "dev-mac") "dev-phone" else "dev-mac"
                throwsCode("malformed") { hint.open(unlockKeys, "$other/enc", other) }
            }
        }
        eq(parsePushAck(pushAckMessage(acks)), acks)
        for (c in push["unlock_requested_invalid_acks"].arr()) throwsCode("malformed") { pushAckMessage(listOf(Json.write(c["ack"]))) }
        for (c in push["unlock_requested_invalid"].arr()) {
            for (field in listOf("client", "relay")) {
                val v = if (field == "client") PushVerifier.CLIENT else PushVerifier.RELAY
                val at = c["now"].l().toULong()
                val book = PushHintBook()
                for (i in c["book"].arr()) book.offerUnlock(verifyUnlockHint(Json.write(hints[(i as Long).toInt()]), logL(), at, v))
                val got = try {
                    book.offerUnlock(verifyUnlockHint(Json.write(c["hint"]), logL(), at, v))
                    "accepted"
                } catch (e: AtemException) {
                    e.codeOf()
                }
                eq(got, c[field], "${c["name"]} ($field)")
            }
        }
        for (seq in push["unlock_requested_sequences"].arr()) {
            val book = PushHintBook()
            val verdicts = seq["hints"].arr().map {
                when (book.offerUnlock(verifyUnlockHint(Json.write(hints[(it as Long).toInt()]), logL(), nowU, PushVerifier.RELAY))) {
                    HintOffer.ACCEPTED -> "accepted"
                    HintOffer.IDEMPOTENT -> "idempotent"
                    HintOffer.IGNORED_AFTER_RESOLVED -> "ignored_after_resolved"
                }
            }
            eq(verdicts, seq["verdicts"], seq["name"].s())
        }
        for (c in push["unlock_cross_kind"].arr()) {
            val source = push[c["from"].s()]
            val hint = if (c["index"] != null) source[(c["index"] as Long).toInt()] else source
            throwsCode(c["code"].s()) {
                if (c["verifier"] == "unlock") verifyUnlockHint(Json.write(hint), logL(), nowU, PushVerifier.CLIENT)
                else verifyPushHint(Json.write(hint), logL(), nowU, PushVerifier.CLIENT)
            }
        }
    }
    check("unlock ops: every message read or refused, and the resend digests") {
        for (c in push["unlock_ops"].arr()) {
            val message = Json.write(c["message"])
            val ok = try {
                when (c["op"].s()) {
                    "unlock_get" -> unlockGetRead(message)
                    "unlock_answer" -> unlockAnswerRead(message)
                    "unlock_pending" -> unlockPendingRead(message)
                    else -> unlockResultRead(message)
                }
                true
            } catch (e: AtemException) {
                eq(e.codeOf(), "malformed", c["name"].s())
                false
            }
            eq(ok, c["valid"], c["name"].s())
        }
        for (c in push["unlock_same_answers"].arr()) {
            val a = unlockAnswerRead(Json.write(c["a"]))
            val b = unlockAnswerRead(c["b_raw"]?.s() ?: Json.write(c["b"]))
            eq(a.digest, c["a_digest_hex"], c["name"].s())
            eq(a.digest == b.digest, c["same"], c["name"].s())
        }
        eq(unlockAllowed(listOf("host.unlock")), true)
        eq(unlockAllowed(listOf()), false)
    }


    // K rotation v2 (#234) over designs/protocol/fixtures/keys/keys-v1.json
    // and r9-vectors-push-hint's key part: the order at each head, a
    // manager's states and grants (purposes KeyState and KeyGrant, both
    // routine) byte for byte, the builders' refusals, every
    // state judged at every head, the host.keys messages, the migration
    // reports and the key_needed hints.
    val kv = Json.parse(File(File(dir, "keys"), "keys-v1.json").readText())
    val kvChain = kv["chain"].arr().map { Json.write(it["entry"]) }
    val kvLogs = (6..kvChain.size).associateWith {
        MembershipLog.verify(kv["inputs"]["account_id"].s(), kv["inputs"]["genesis_hash"].s(),
            kvChain.subList(0, it), HostClock(kv["inputs"]["judge_now"].l().toULong(), 1000uL, "boot-1"))
    }
    val kvJdk = JdkKeys()
    for ((name, k) in kv["inputs"]["keys"].obj()) {
        if (k["auth_alg"] == "p256") kvJdk.addP256(name, unhex(k["auth_secret"].s()), unhex(k["auth_pub"].s()))
    }
    fun kvRecord(name: String) = (kv["statements"].arr() + kv["grants"].arr()).first { it["name"] == name }
    val kvHost = KeyHost(kv["inputs"]["host"]["device_id"].s(), unhex(kv["inputs"]["host"]["device_pub"].s()))
    fun kvK(kid: String) = unhex(kv["inputs"]["k"][kid]["secret"].s())
    val kid1 = "b982533d"
    val kid2 = "7a3c9e10"
    check("keys: the order at each head") {
        for (h in kv["heads"].arr()) {
            val seq = h["seq"].l().toInt()
            eq(keyCurrentKid(kvLogs.getValue(seq)), h["current_kid"], "head $seq")
            eq(keyListedKids(kvLogs.getValue(seq)), h["listed"], "head $seq")
        }
    }
    check("keys: a manager's states are the vectors (purpose KeyState, routine)") {
        for (c in listOf(
            listOf("S1", 8, "dev-mac", KeyModeKind.ENABLING, kid1),
            listOf("S2", 8, "dev-mac", KeyModeKind.ON, kid1),
            listOf("S4", 11, "dev-mac", KeyModeKind.ENABLING, kid2),
            listOf("S5", 11, "dev-mac", KeyModeKind.ON, kid2),
            listOf("S6", 11, "dev-laptop", KeyModeKind.ENABLING, kid2),
        )) {
            val (name, head, signer) = Triple(c[0] as String, c[1] as Int, c[2] as String)
            val request = keyStateRequest(kvLogs.getValue(head), signer, c[3] as KeyModeKind, c[4] as String)
            val sr = request.signingRequest(signer)
            eq(sr.purpose, SigningPurpose.KEY_STATE, name)
            eq(sr.freshConfirmation, false, name)
            eq(sr.label, "atem-account-state-v2")
            eq(hex(sr.input), hex(request.statementBytes()))
            eq(sr.bodyJson, null)
            // The JDK's signature (a random nonce) is one a host takes.
            val signed = request.finish(kvJdk.sign(sr)) as KeySigned.State
            eq(keyCheckState(kvLogs.getValue(head), signed.state.statement, signed.state.signature).signer, signer)
            // The vector's own signature (RFC 6979) finishes to the vector.
            val r = kvRecord(name)
            val vector = request.finish(unhex(r["signature_hex"].s())) as KeySigned.State
            eq(hex(vector.state.statement), r["statement_hex"], name)
            eq(hex(vector.state.signature), r["signature_hex"], name)
            eq(Json.parse(keyStateToJson(vector.state)), r["wire"], name)
            eq(keyStateParse(vector.state.statement).signer, signer)
        }
    }
    check("keys: a manager's grants (purpose KeyGrant, routine) name this host and kid; with the vectors' ephemeral, the vectors' bytes") {
        val at11 = kvLogs.getValue(11)
        val request = keyGrantRequest(at11, "dev-mac", kvHost, kid2, kvK(kid2))
        val sr = request.signingRequest("dev-mac")
        eq(sr.purpose, SigningPurpose.KEY_GRANT)
        eq(sr.freshConfirmation, false)
        val grant = (request.finish(kvJdk.sign(sr)) as KeySigned.Grant).grant
        val fields = keyGrantParse(grant.statement)
        eq(fields.deviceId, "host-a")
        eq(fields.kid, kid2)
        eq(keyGrantFromJson(keyGrantToJson(grant)).statement.toList(), grant.statement.toList())
        for (c in listOf(listOf("G1", 8, "dev-mac", kid1), listOf("G2", 11, "dev-mac", kid2), listOf("G3", 11, "dev-laptop", kid2))) {
            val r = kvRecord(c[0] as String)
            val again = keyGrantRequestWithIkm(kvLogs.getValue(c[1] as Int), c[2] as String, kvHost, c[3] as String,
                kvK(c[3] as String), unhex(r["ikmE_hex"].s()))
            val g = (again.finish(unhex(r["signature_hex"].s())) as KeySigned.Grant).grant
            eq(Json.parse(keyGrantToJson(g)), r["wire"], c[0] as String)
            eq(hex(keyGrantInfo("acct-test-1", "host-a", kvHost.devicePub, c[3] as String)), r["info_hex"], c[0] as String)
        }
    }
    check("keys: the builders refuse before signing as a host would") {
        val at11 = kvLogs.getValue(11)
        throwsCode("not_current_kid") { keyStateRequest(at11, "dev-mac", KeyModeKind.ON, kid1) }
        throwsCode("kid_not_listed") { keyStateRequest(at11, "dev-mac", KeyModeKind.ON, "00000000") }
        throwsCode("signer_not_manager") { keyStateRequest(at11, "dev-phone", KeyModeKind.ON, kid2) }
        throwsCode("signer_not_p256") { keyStateRequest(at11, "dev-desk", KeyModeKind.ON, kid2) }
        throwsCode("signer_unknown") { keyStateRequest(at11, "dev-nobody", KeyModeKind.ON, kid2) }
        throwsCode("mismatch") { keyGrantRequest(at11, "dev-mac", KeyHost("host-b", kvHost.devicePub), kid2, kvK(kid2)) }
    }
    check("keys: every state judged at every head") {
        var judged = 0
        for (j in kv["judgements"].arr()) {
            if (j["kind"] != "state" || j["head"] !is Long) continue
            val r = kvRecord(j["item"].s())
            val log = kvLogs.getValue(j["head"].l().toInt())
            val got = try {
                keyCheckState(log, unhex(r["statement_hex"].s()), unhex(r["signature_hex"].s()))
                null
            } catch (e: AtemException.Keys) {
                e.code
            }
            eq(got, j["code"], "${j["item"]} at ${j["head"]}")
            judged++
        }
        eq(judged > 100, true)
    }
    check("keys: the host.keys messages read or refused") {
        for (c in kv["key_ops"]["key_info"].arr()) {
            val ok = try { keyInfoRead(c["text"].s()); true } catch (e: AtemException.Keys) { false } catch (e: AtemException.Invalid) { false }
            eq(ok, c["valid"], "key_info ${c["name"]}")
        }
        for (c in kv["key_ops"]["key_put_result"].arr()) {
            val ok = try { keyPutResultRead(c["text"].s()); true } catch (e: AtemException.Keys) { false } catch (e: AtemException.Invalid) { false }
            eq(ok, c["valid"], "key_put_result ${c["name"]}")
        }
        val id = "aaaaaaaa-0000-4000-8000-0000000000f1"
        eq(Json.parse(keyGetMessage(id)), Json.parse(kv["key_ops"]["key_get"].arr()[0]["text"].s()))
        val r4 = kvRecord("S4")
        val state = KeySignedState(unhex(r4["statement_hex"].s()), unhex(r4["signature_hex"].s()))
        val g2 = keyGrantFromJson(Json.write(kvRecord("G2")["wire"]))
        val g1 = keyGrantFromJson(Json.write(kvRecord("G1")["wire"]))
        eq(Json.parse(keyPutMessage(id, state, listOf(g2, g1))),
            Json.parse(kv["key_ops"]["key_put"].arr().first { it["name"] == "state_and_grants" }["text"].s()))
        throwsCode("malformed") { keyPutMessage(id, null, listOf()) }
        eq(keysAllowed(listOf("host.keys")), true)
        eq(keysAllowed(listOf("host.unlock")), false)
        val on = keyInfoRead(kv["key_ops"]["key_info"].arr().first { it["name"] == "on_needed" }["text"].s())
        eq(on.need, KeyNeedKind.ON)
        val s4Hash = r4["state_hash"].s()
        eq(keyVerifyMigrationReport(kvK(kid2), "acct-test-1", "host-a", kid2, s4Hash, on.migration!!), true)
        eq(keyVerifyMigrationReport(kvK(kid1), "acct-test-1", "host-a", kid2, s4Hash, on.migration!!), false)
        eq(keyVerifyMigrationReport(kvK(kid2), "acct-test-1", "host-a", kid2, kvRecord("S1")["state_hash"].s(), on.migration!!), false)
        // `remaining` is bound by the proof: one with rows left checks with its own count only.
        eq(keyVerifyMigrationReport(kvK(kid2), "acct-test-1", "host-a", kid2, s4Hash, on.migration!!.copy(remaining = 1uL)), false)
        val left = keyInfoRead(kv["key_ops"]["key_info"].arr().first { it["name"] == "migrating_with_rows_left" }["text"].s())
        eq(left.migration!!.remaining, 37uL)
        eq(keyVerifyMigrationReport(kvK(kid2), "acct-test-1", "host-a", kid2, s4Hash, left.migration!!), true)
        eq(keyInfoHost(on).deviceId, "host-a")
    }
    check("keys: the migration reports") {
        for (r in kv["migration_reports"]["reports"].arr()) {
            val made = keyMigrationReport(kvK(r["kid"].s()), r["account"].s(), r["device_id"].s(), r["kid"].s(), r["state_hash"].s(),
                r["remaining"].l().toULong())
            eq(made.keyProof, r["key_proof"], r["name"].s())
            eq(made.remaining, r["remaining"].l().toULong(), r["name"].s())
        }
        for (c in kv["migration_reports"]["checks"].arr()) {
            val r = kv["migration_reports"]["reports"].arr().first { it["name"] == c["report"] }
            eq(keyVerifyMigrationReport(kvK(c["k_kid"].s()), c["account"].s(), c["device_id"].s(), c["kid"].s(), c["state_hash"].s(),
                KeyMigrationReport(r["kid"].s(), r["state_hash"].s(), c["remaining"].l().toULong(), r["key_proof"].s())), c["verified"])
        }
    }
    check("key_needed hints: verify, open, acks, refusals and the other kinds") {
        val hints = push["key_needed"].arr()
        val details = push["key_needed_details"].arr()
        val nowK = push["verifier_now"].l().toULong()
        val keyKeys = JdkKeys()
        for (device in listOf("dev-mac", "dev-phone")) {
            keyKeys.addX25519("$device/enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
        }
        for ((i, h) in hints.withIndex()) {
            val hint = verifyKeyHint(Json.write(h), logL(), nowK, PushVerifier.CLIENT)
            verifyKeyHint(Json.write(h), logL(), nowK, PushVerifier.RELAY)
            hint.checkSealed()
            eq(Json.parse(hint.ackJson()), push["key_needed_acks"][i])
            val state = hint.state()
            if (state is KeyHintStateInfo.Open) {
                val plain = hint.open(keyKeys, "${state.deviceId}/enc", state.deviceId)
                val need = when (plain.need) { KeyNeedKind.GRANT -> "grant"; KeyNeedKind.STATE -> "state"; KeyNeedKind.ON -> "on" }
                eq("{\"kid\":\"${plain.kid}\",\"need\":\"$need\"}", details[i]["plain_jcs"])
                val other = if (state.deviceId == "dev-mac") "dev-phone" else "dev-mac"
                throwsCode("malformed") { hint.open(keyKeys, "$other/enc", other) }
            }
            throwsCode("malformed") { verifyPushHint(Json.write(h), logL(), nowK, PushVerifier.CLIENT) }
            throwsCode("malformed") { verifyUnlockHint(Json.write(h), logL(), nowK, PushVerifier.CLIENT) }
        }
        for (c in push["key_needed_invalid"].arr()) {
            for (field in listOf("client", "relay")) {
                val v = if (field == "client") PushVerifier.CLIENT else PushVerifier.RELAY
                val at = c["now"].l().toULong()
                val book = PushHintBook()
                for (i in c["book"].arr()) book.offerKey(verifyKeyHint(Json.write(hints[(i as Long).toInt()]), logL(), at, v))
                val got = try {
                    book.offerKey(verifyKeyHint(Json.write(c["hint"]), logL(), at, v))
                    "accepted"
                } catch (e: AtemException) {
                    e.codeOf()
                }
                eq(got, c[field], "${c["name"]} ($field)")
            }
        }
        val book = PushHintBook()
        val open = verifyKeyHint(Json.write(hints[0]), logL(), nowK, PushVerifier.CLIENT)
        eq(book.offerKey(open), HintOffer.ACCEPTED)
        eq(book.offerKey(verifyKeyHint(Json.write(hints[3]), logL(), nowK, PushVerifier.CLIENT)), HintOffer.ACCEPTED)
        eq(book.isKeyResolved(open.need()), true)
        eq(book.offerKey(verifyKeyHint(Json.write(hints[1]), logL(), nowK, PushVerifier.CLIENT)), HintOffer.IGNORED_AFTER_RESOLVED)
    }

    // Credential requests, lock states and automatic unlock over
    // designs/protocol/fixtures/credentials/cred-requests-v1.json (designs/
    // credentials.md "Requests", "Lock states", "Unlock"), against the
    // credentials vectors' device list with the file's own hosts, and
    // r9-vectors-push-hint's cred part.
    val cq = Json.parse(File(File(dir, "credentials"), "cred-requests-v1.json").readText())
    val cqLog = MembershipLog.verify(credList["account_id"].s(), credList["genesis_hash"].s(),
        (credList["entries"].arr() + cq["inputs"]["entries"].arr()).map { Json.write(it) },
        HostClock(credList["now"]["wall_ms"].l().toULong(), credList["now"]["mono_ms"].l().toULong(), credList["now"]["boot_id"].s()))
    // What `read` makes of the case's JSON: its value, or null once the
    // refusal's reason is the case's.
    fun <T> cqRead(c: Any?, read: (String) -> T): T? {
        val got = try {
            read(c["json"].s())
        } catch (e: AtemException.Invalid) {
            eq(e.code, "malformed", c["name"].s())
            eq(mapOf("refused" to e.detail), c["expect"], c["name"].s())
            return null
        }
        eq(c["expect"], mapOf("accepted" to true), c["name"].s())
        return got
    }
    // The host's message is the case's but for its fresh id.
    fun cqSame(c: Any?, message: String) {
        fun parts(json: String): Triple<Any?, Any?, Any?> {
            val m = Json.parse(json)
            return Triple(m["type"], m["data"].obj().filterKeys { it != "id" }, m["data"]["id"])
        }
        val (got, want) = parts(message) to parts(c["json"].s())
        eq(got.first to got.second, want.first to want.second, c["name"].s())
        eq(got.third != want.third, true, "a fresh id")
    }
    fun cqProof(p: Any?) = when (p["kind"].s()) {
        "secure_enclave" -> MachineProof.SecureEnclave(Base64.getDecoder().decode(p["sig"].s()))
        "tpm2" -> MachineProof.Tpm2(Base64.getDecoder().decode(p["sig"].s()))
        else -> MachineProof.Fingerprint(p["value"].s())
    }
    // As its wire form writes it.
    fun cqProofWire(p: MachineProof?) = when (p) {
        is MachineProof.SecureEnclave -> mapOf("kind" to "secure_enclave", "sig" to Base64.getEncoder().encodeToString(p.sig))
        is MachineProof.Tpm2 -> mapOf("kind" to "tpm2", "sig" to Base64.getEncoder().encodeToString(p.sig))
        is MachineProof.Fingerprint -> mapOf("kind" to "fingerprint", "value" to p.value)
        null -> null
    }
    check("credential requests: the access requests, read and written") {
        for (c in cq["requests"].arr()) {
            val request = cqRead(c, ::credRequestRead) ?: continue
            eq(request.expiresAt - request.createdAt, 86400000uL, c["name"].s())
            eq(credRequestJson(request), c["json"], c["name"].s())
        }
    }
    check("credential requests: the host.creds messages both ways") {
        for (c in cq["messages"].arr()) {
            when (c["op"].s().takeIf { c["to"] == "client" }) {
                "cred_requests_result" -> cqRead(c, ::credRequestsResultRead)?.let { cqSame(c, credRequestsResultMessage(it.re, it.requests)) }
                "cred_answer_result" -> cqRead(c, ::credAnswerResultRead)?.let { cqSame(c, credAnswerResultMessage(it.re, it.requestId, it.outcome)) }
                "host_lock_result" -> cqRead(c, ::hostLockResultRead)?.let { cqSame(c, hostLockResultMessage(it.re, it.counter)) }
                else -> {
                    val request = cqRead(c, ::credsRequestRead) ?: continue
                    val data = Json.parse(c["json"].s())["data"]
                    val got = when (request) {
                        is CredsRequest.CredRequests -> listOf("cred_requests", request.id)
                        is CredsRequest.CredAnswer -> listOf("cred_answer", request.id, request.requestId, request.answer.name.lowercase())
                        is CredsRequest.HostLock -> listOf("host_lock", request.id, Base64.getEncoder().encodeToString(request.lock.statement),
                            Base64.getEncoder().encodeToString(request.lock.signature))
                        is CredsRequest.UnlockBegin -> listOf("unlock_begin", request.id)
                    }
                    val want = listOf(data["op"], data["id"]) + when (data["op"]) {
                        "cred_answer" -> listOf(data["request_id"], data["answer"])
                        "host_lock" -> listOf(data["lock"]["statement"], data["lock"]["signature"])
                        else -> listOf()
                    }
                    eq(got, want, c["name"].s())
                }
            }
        }
    }
    check("unlock: what an unlock_pending says of itself") {
        for (c in cq["asks"].arr()) {
            val pending = cqRead(c, ::unlockPendingRead) ?: continue
            val ask = Json.parse(c["json"].s())["data"]["ask"].obj()
            val by = pending.ask.by
            eq(when (by) {
                is UnlockAskedBy.Auto -> listOf("auto", null)
                is UnlockAskedBy.Person -> listOf("person", null)
                is UnlockAskedBy.Session -> listOf("session", by.sessionId)
            }, listOf(ask["by"], ask["session_id"]), c["name"].s())
            eq(cqProofWire(pending.ask.machine), ask["machine"], c["name"].s())
            cqSame(c, unlockPendingMessage(pending.re, pending.unlockId, pending.request, pending.signature, pending.ask))
        }
    }
    check("unlock: the machine proofs") {
        for (c in cq["machine_proofs"].arr()) {
            val (host, requestHash) = c["host_id"].s() to c["request_hash"].s()
            val proof = cqProof(c["proof"])
            if (c["expect"].obj()["accepted"] == true) verifyMachineProof(cqLog, host, requestHash, proof)
            else eq(custodyCode { verifyMachineProof(cqLog, host, requestHash, proof) }.first, c["expect"]["refused"], c["name"].s())
            val raw = c.obj()["key_signature"] ?: continue
            eq(hex(machineProofInput(cq["inputs"]["account"].s(), host, requestHash)), c["input"], c["name"].s())
            // The hardware key's own signature has a high S; the proof's is low.
            eq(cqProofWire(machineProofSigned(c["proof"]["kind"].s(), unhex(raw.s()))), c["proof"], c["name"].s())
        }
        throwsCode("malformed") { verifyMachineProof(cqLog, "host-tpm", "ab".repeat(32), MachineProof.Tpm2(ByteArray(63))) }
    }
    check("unlock: automatic unlock, and its grant that asks nobody") {
        val managers = hlManagers()
        var released = 0
        for (c in cq["auto"]["cases"].arr()) {
            val name = c["name"].s()
            val pending = unlockPendingRead(c["pending"].s())
            val evidence = c["evidence"]
            val at = c["now"].l().toULong()
            val expect = c["expect"].obj()
            fun run() = unlockCheckRequestAuto(cqLog, c["custodian"].s(), c["held"]?.let { cq["auto"]["copies"][it.s()].s() },
                pending.request, pending.signature, at, pending.ask,
                AutoUnlockEvidence(evidence["own_channel"] as Boolean,
                    evidence["lock"]?.let { StationLock.Statement(credSigned(it)) } ?: StationLock.HasNone,
                    evidence["highest_seen"].s().toULong(), evidence["same_network"] as Boolean, evidence["only_link"] as Boolean))
            if (expect["refused"] != null) {
                val (code, _, denied) = custodyCode { run() }
                eq(code, expect["refused"], name)
                eq(denied != null, true, "$name: the denial to send")
                continue
            }
            when (val decided = run()) {
                is AutoUnlock.AskPerson -> {
                    eq(decided.condition.toLong() to decided.reason, expect["condition"] to expect["reason"], name)
                }
                is AutoUnlock.Release -> {
                    eq(expect["released"], true, name)
                    eq(decided.checked.verdict() is UnlockVerdict.AutoRelease, true, name)
                    eq(decided.checked.mode(), null, name)
                    val request = UnlockGrantRequest(cqLog, decided.checked, unhex(cq["auto"]["storage_key"].s()), at, "mgr-1")
                    val sr = request.signRequest()
                    eq(sr.purpose to sr.freshConfirmation, SigningPurpose.UNLOCK_GRANT_ROUTINE to false, name)
                    eq(request.confirmations(), listOf<UnlockConfirmation>(), name)
                    val clock = object : CustodianClock {
                        override fun nowMs(): ULong = at
                    }
                    val grant = signUnlockGrant(managers, request, listOf(), cqLog, clock)
                    eq(unlockCheckGrant(cqLog, grant, pending.request, cq["inputs"]["account"].s(), "host-tpm").signer(), "mgr-1", name)
                    released++
                }
            }
        }
        eq(released, 4)
    }
    check("lock states: read and written") {
        for (c in cq["states"].arr()) {
            val state = cqRead(c, ::credStateRead) ?: continue
            val wire = Json.parse(c["json"].s()).obj()
            val lock = state.state
            eq(when (lock) {
                is LockState.Locked -> listOf("locked", null)
                is LockState.Unlocked -> listOf("unlocked", null)
                is LockState.Session -> listOf("session", lock.sessions)
            }, listOf(wire["state"], wire["sessions"]), c["name"].s())
            eq(listOf(state.cause.name.lowercase(), state.since.toLong(), state.by, state.lock.toLong()),
                listOf(wire["cause"], wire["since"], wire["by"], wire["lock"]), c["name"].s())
            eq(state.defaults.map {
                val scope = it.scope
                listOf(it.service, it.reference, (scope as? DefaultScope.Group)?.groupId, (scope as? DefaultScope.Session)?.sessionId)
            }, wire["defaults"].arr().map { listOf(it["service"], it["ref"], it.obj()["group_id"], it.obj()["session_id"]) }, c["name"].s())
            eq(state.tools?.let { Pair(it.version.toLong(), it.missing) },
                wire["tools"]?.let { Pair(it["version"].l(), credStrings(it["missing"])) }, c["name"].s())
            eq(credStateJson(state), c["json"], c["name"].s())
        }
    }
    check("cred_requested hints: verify, open, acks, refusals and the other kinds") {
        val hints = push["cred_requested"].arr()
        val at = push["verifier_now"].l().toULong()
        val hintKeys = JdkKeys()
        for (device in listOf("dev-mac", "dev-phone")) {
            hintKeys.addX25519("$device/enc", unhex(push["recipient_secrets"][device].s()), unhex(keys[device]["enc"]["pub_hex"].s()))
        }
        fun read(h: Any?, now: ULong = at, verifier: PushVerifier = PushVerifier.CLIENT) = verifyCredRequestHint(Json.write(h), logL(), now, verifier)
        for ((i, h) in hints.withIndex()) {
            read(h, verifier = PushVerifier.RELAY)
            val hint = read(h)
            hint.checkSealed()
            eq(Json.parse(hint.ackJson()), push["cred_requested_acks"][i])
            eq(hint.expiresAt() - hint.createdAt(), 900000uL)
            eq(hint.request().requestId, h["body"]["request_id"])
            when (val state = hint.state()) {
                is CredRequestHintStateInfo.Open -> {
                    val request = hint.open(hintKeys, "${state.deviceId}/enc", state.deviceId)
                    eq(credRequestJson(request), push["cred_requested_details"][i]["plain_jcs"])
                    val other = if (state.deviceId == "dev-mac") "dev-phone" else "dev-mac"
                    throwsCode("malformed") { hint.open(hintKeys, "$other/enc", other) }
                }
                is CredRequestHintStateInfo.Resolved ->
                    eq(state.reason.name.lowercase() to state.resolvedAt.toLong(), h["body"]["reason"] to h["body"]["resolved_at"])
            }
            throwsCode("malformed") { verifyPushHint(Json.write(h), logL(), at, PushVerifier.CLIENT) }
            throwsCode("malformed") { verifyUnlockHint(Json.write(h), logL(), at, PushVerifier.CLIENT) }
            throwsCode("malformed") { verifyKeyHint(Json.write(h), logL(), at, PushVerifier.CLIENT) }
        }
        for (c in push["cred_requested_invalid"].arr()) {
            for ((field, verifier) in listOf("client" to PushVerifier.CLIENT, "relay" to PushVerifier.RELAY)) {
                val then = c["now"].l().toULong()
                val book = PushHintBook()
                for (i in c["book"].arr()) book.offerCredRequest(read(hints[(i as Long).toInt()], then, verifier))
                val got = try {
                    book.offerCredRequest(read(c["hint"], then, verifier))
                    "accepted"
                } catch (e: AtemException) {
                    e.codeOf()
                }
                eq(got, c[field], "${c["name"]} ($field)")
            }
        }
        for (c in push["cred_cross_kind"].arr()) {
            if (c["verifier"] == "cred") throwsCode(c["code"].s()) { read(push[c["from"].s()].arr()[(c["index"] as Long).toInt()]) }
        }
        for (c in push["cred_requested_invalid_acks"].arr()) throwsCode("malformed") { pushAckMessage(listOf(Json.write(c["ack"]))) }
        val book = PushHintBook()
        val about = read(hints[0]).request()
        eq(book.offerCredRequest(read(hints[0])), HintOffer.ACCEPTED)
        eq(book.offerCredRequest(read(hints[0])), HintOffer.IDEMPOTENT)
        eq(book.isCredRequestResolved(about), false)
        eq(book.offerCredRequest(read(hints[3])), HintOffer.ACCEPTED)
        eq(book.isCredRequestResolved(about), true)
        eq(book.offerCredRequest(read(hints[1])), HintOffer.IGNORED_AFTER_RESOLVED)
    }

    // --------------------------- the field seal and a group's repos document
    val pr = Json.parse(File(File(dir, "groups"), "group-repos-v1.json").readText())
    fun prK(kid: String) = unhex(pr["inputs"]["k"][kid]["secret"].s())
    fun prStrings(v: Any?) = v.arr().map { it.s() }
    fun fieldCode(f: () -> Unit): String {
        try {
            f()
        } catch (e: AtemException.Field) {
            return e.code
        }
        throw AssertionError("expected a field refusal")
    }
    fun reposRefusal(f: () -> Unit): Pair<String, String> {
        try {
            f()
        } catch (e: AtemException.Repos) {
            return e.code to e.detail
        }
        throw AssertionError("expected a repos refusal")
    }
    check("group repos: the field seals, both ways") {
        for (c in pr["field_seals"].arr()) {
            val (kid, record, field) = listOf(c["kid"].s(), c["record"].s(), c["field"].s())
            val plain = unhex(c["plain"].s())
            eq(fieldSealWithNonce(kid, unhex(c["key"].s()), record, field, plain, unhex(c["nonce"].s())), c["text"], c["name"].s())
            val fresh = fieldSeal(kid, unhex(c["key"].s()), record, field, plain)
            for (text in listOf(c["text"].s(), fresh)) {
                eq(hex(fieldOpen(kid, unhex(c["key"].s()), record, field, text)), c["plain"], c["name"].s())
                if (text.isNotEmpty()) eq(fieldKid(text), kid)
            }
        }
    }
    check("group repos: a field that doesn't open") {
        for (c in pr["field_open_refused"].arr()) {
            val kid = c["kid"].s()
            eq(fieldCode { fieldOpen(kid, prK(kid), c["record"].s(), c["field"].s(), c["text"].s()) }, c["code"], c["name"].s())
        }
        eq(fieldCode { fieldSeal("0123abcd", ByteArray(31), "r", "f", utf8("x")) }, "bad_key")
        eq(fieldCode { fieldSeal("0123ABCD", ByteArray(32), "r", "f", utf8("x")) }, "bad_kid")
    }
    check("group repos: documents built, read, hashed, sealed and opened") {
        for (c in pr["documents"].arr()) {
            val id = c["group_id"].s()
            val bytes = utf8(c["document"].s())
            val made = groupReposBuildWithSalt(id, unhex(c["salt"].s()), prStrings(c["repos"]))
            eq(hex(made.document), hex(bytes), c["name"].s())
            eq(Triple(made.groupId, made.repos, made.reposHash), Triple(id, prStrings(c["keys"]), c["repos_hash"].s()))
            eq(made.labels, prStrings(c["labels"]))
            eq(groupReposHash(bytes), c["repos_hash"])
            val built = groupReposBuild(id, prStrings(c["repos"]))
            eq(built.repos to built.labels, prStrings(c["keys"]) to prStrings(c["labels"]))
            eq(built.reposHash != c["repos_hash"].s(), true, "a fresh salt")
            for ((kid, sealed) in c["sealed"].obj()) {
                eq(groupReposSealWithNonce(kid, prK(kid), bytes, unhex(sealed["nonce"].s())), sealed["text"], c["name"].s())
                for (text in listOf(sealed["text"].s(), groupReposSeal(kid, prK(kid), bytes))) {
                    eq(hex(groupReposOpen(kid, prK(kid), id, text)), hex(bytes))
                }
            }
        }
        for (c in pr["remotes"].arr()) {
            val key = repoKeyOfRemote(c["remote"].s())
            eq(key, c["key"], c["remote"].s())
            if (key != null) eq(groupReposBuild(pr["documents"][0]["group_id"].s(), listOf(key)).repos, listOf(key))
        }
        for (c in pr["reads"].arr()) {
            val got = groupReposRead(utf8(c["document"].s()))
            eq(hex(got.document), hex(utf8(c["document"].s())), c["name"].s())
            eq(Triple(got.groupId, got.repos, got.reposHash), Triple(c["group_id"].s(), prStrings(c["keys"]), c["repos_hash"].s()))
            eq(got.labels, prStrings(c["labels"]))
        }
    }
    check("group repos: documents the builder and the reader refuse") {
        for (c in pr["build_refused"].arr()) {
            val got = reposRefusal { groupReposBuildWithSalt(c["group_id"].s(), unhex(c["salt"].s()), prStrings(c["repos"])) }
            eq(got, c["code"].s() to c["reason"].s(), c["name"].s())
        }
        for (c in pr["read_refused"].arr()) {
            eq(reposRefusal { groupReposRead(utf8(c["document"].s())) }, c["code"].s() to c["reason"].s(), c["name"].s())
        }
        for (c in pr["read_refused_bytes"].arr()) {
            eq(reposRefusal { groupReposRead(unhex(c["document_hex"].s())) }, c["code"].s() to c["reason"].s(), c["name"].s())
        }
        for (c in pr["padded"]["cases"].arr()) {
            val bytes = utf8(pr["padded"]["document"].s().padEnd(c["bytes"].l().toInt(), ' '))
            eq(groupReposHash(bytes), c["repos_hash"])
            if (c["code"] == null) eq(groupReposRead(bytes).reposHash, c["repos_hash"])
            else eq(reposRefusal { groupReposRead(bytes) }, c["code"].s() to c["reason"].s())
        }
    }
    check("group repos: an opened document accepted for its entry, in order") {
        for (c in pr["acceptance"].arr()) {
            val entry = c["entry"]
            val accept = { groupReposAccept(utf8(c["document"].s()), entry["repos_hash"].s(), entry["id"].s()) }
            if (c["code"] == null) eq(accept().reposHash, entry["repos_hash"], c["name"].s())
            else eq(reposRefusal { accept() }, c["code"].s() to c["reason"].s(), c["name"].s())
        }
        throwsCode("malformed") { groupReposAccept(utf8("{}"), "AB", "") }
    }

    // session_groups of host-work/requests-v1.json (groups.md §4): which
    // groups match a session, and which one it belongs to.
    check("session groups: the matches and the session's group") {
        val section = requests["session_groups"]
        val groups = section["groups"].arr().map { p ->
            GroupInfo(p["id"].s(), p["name"].s(), p["address"].s(), prStrings(p["hosts"]), p["messaging"] == true, p.obj()["repos_hash"]?.s())
        }
        val documents = prStrings(section["documents"]).map { utf8(it) }
        val cases = section["cases"].arr()
        eq(cases.size, 17)
        for (c in cases) {
            val matches = matchingGroups(groups, documents, c["host_id"].s(), c["repo_key"]?.s())
            eq(matches.map { it.id }, prStrings(c["matches"]), c["name"].s())
            eq(sessionGroup(matches, c["named"]?.s())?.id, c["group_id"], c["name"].s())
        }
        eq(reposRefusal { matchingGroups(groups, listOf(utf8("{}")), "h", null) }.first, "malformed")
    }

    // ------------------------------------------ memory, skill and vault rows
    val rw = Json.parse(File(File(dir, "rows"), "rows-v1.json").readText())
    val rwKid = rw["inputs"]["kid"].s()
    fun rwK(kid: String = rwKid) = unhex(rw["inputs"]["k"][kid]["secret"].s())
    fun rowScope(v: Any?) = RowScopeData(v["scope"].s(), v["host"].s(), v["group"].s(), v["repo"].s())
    fun textMap(v: Any?) = v.obj().entries.associate { (key, value) -> key to value.s() }
    // A freshly sealed text, opened as the record and field of a listed one.
    fun boundAs(text: String, listed: Any?) =
        eq(hex(fieldOpen(rwKid, rwK(), listed["record"].s(), listed["field"].s(), text)), listed["plain_hex"])
    check("rows: the four scope fields, built, read and refused") {
        for (c in rw["scopes"].arr()) {
            val want = rowScope(c["scope"])
            val built = when (want.scope) {
                "global" -> rowScopeGlobal()
                "host" -> rowScopeHost(want.host)
                "group" -> rowScopeGroup(want.group)
                else -> rowScopeRepo(rwKid, rwK(), c["repo_key"].s())
            }
            eq(built, want, c["name"].s())
            rowScopeCheck(want)
        }
        for (c in rw["scopes_refused"].arr()) {
            val scope = rowScope(c["scope"])
            eq(fieldCode { rowScopeCheck(scope) }, "bad_row", c["name"].s())
            eq(fieldCode { factSeal(rwKid, rwK(), "mem-1", scope, "text") }, "bad_row", c["name"].s())
        }
        for (key in rw["repo_keys_refused"].arr()) eq(fieldCode { rowScopeRepo(rwKid, rwK(), key.s()) }, "bad_row", key.s())
        eq(fieldCode { rowScopeRepo(rwKid, ByteArray(31), "github.com/a/b") }, "bad_key")
    }
    check("rows: a fact, sealed, hashed and opened") {
        val c = rw["fact"]
        val (id, content) = c["id"].s() to c["content"].s()
        val scope = rowScope(c["scope"])
        eq(factOpen(rwKid, rwK(), id, c["sealed"]["text"].s()), content)
        val sealed = factSeal(rwKid, rwK(), id, scope, content)
        eq(sealed.scope, scope)
        eq(sealed.contentHash, c["content_hash"])
        boundAs(sealed.content, c["sealed"])
        eq(fieldCode { factSeal(rwKid, rwK(), id, scope, "") }, "bad_row")
    }
    check("rows: a skill version, sealed, hashed and opened") {
        val c = rw["skill"]
        val (scope, name, version) = Triple(rowScope(c["scope"]), c["skill"].s(), c["version"].l().toULong())
        val plain = c["files"].arr().map { it["path"].s() to it["bytes_hex"].s() }
        fun seal(files: List<SkillFileData>) = skillSeal(rwKid, rwK(), scope, name, version, files)
        val sealed = seal(plain.map { (path, bytes) -> SkillFileData(path, unhex(bytes)) })
        eq(sealed.contentHash, c["content_hash"])
        val listed = c["files"].arr().associate { it["sealed_path"]["text"].s() to it["sealed_file"]["text"].s() }
        for (files in listOf(listed, sealed.files)) {
            eq(files.values.count { it.isEmpty() }, 1, "the empty file")
            val opened = skillOpen(rwKid, rwK(), scope, name, version, files)
            eq(opened.map { it.path to hex(it.bytes) }, plain)
        }
        for (r in rw["skills_refused"].arr()) {
            val kid = r["kid"].s()
            val got = fieldCode {
                skillOpen(kid, rwK(kid), rowScope(r["scope"]), r["skill"].s(), r["version"].l().toULong(), textMap(r["files"]))
            }
            eq(got, r["code"], r["name"].s())
        }
        for (r in rw["skill_seals_refused"].arr()) {
            val files = r["paths"].arr().map { SkillFileData(it.s(), utf8("text")) }
            eq(fieldCode { seal(files) }, "bad_row", r["name"].s())
        }
    }
    check("rows: a vault") {
        val c = rw["vault"]
        val (id, summary) = c["id"].s() to c["summary"]["plain"].s()
        eq(vaultSummaryOpen(rwKid, rwK(), id, c["summary"]["sealed"]["text"].s()), summary)
        boundAs(vaultSummarySeal(rwKid, rwK(), id, summary), c["summary"]["sealed"])
        for (entry in c["entries"].arr()) {
            val plain = entry["plain"].s()
            eq(vaultEntryOpen(rwKid, rwK(), id, entry["sealed"]["text"].s()), plain)
            boundAs(vaultEntrySeal(rwKid, rwK(), id, plain), entry["sealed"])
        }
        for (c in rw["texts_refused"].arr()) {
            val (kid, record, text) = listOf(c["kid"].s(), c["id"].s(), c["text"].s())
            val code = fieldCode {
                when (c["row"]) {
                    "fact" -> factOpen(kid, rwK(kid), record, text)
                    "summary" -> vaultSummaryOpen(kid, rwK(kid), record, text)
                    else -> vaultEntryOpen(kid, rwK(kid), record, text)
                }
            }
            eq(code, c["code"], c["name"].s())
        }
    }
    check("rows: a stored row, sealed again under a new account key") {
        val cases = rw["reseal"]
        val held = cases["kids"].arr().map { AccountKey(it.s(), rwK(it.s())) }
        val repoKeys = cases["repo_keys"].arr().map { it.s() }
        fun reseal(kind: String, row: Any?, keys: List<AccountKey>): ResealedRowData {
            val scope = rowScope(row["scope"])
            return when (kind) {
                "facts" -> {
                    val fact = StoredFactData(row["id"].s(), scope, row["content"].s(), row["content_hash"].s())
                    factReseal(keys, rwKid, repoKeys, fact)
                }
                "skills" -> {
                    val version = row["version"].l().toULong()
                    val skill = StoredSkillData(scope, row["skill"].s(), version, textMap(row["files"]), row["content_hash"].s())
                    skillReseal(keys, rwKid, repoKeys, skill)
                }
                else -> {
                    val entries = row["entries"].arr().map {
                        StoredVaultEntryData(it["entry_no"].l().toUInt(), it["version"].l().toUInt(), it["content"].s())
                    }
                    vaultReseal(keys, rwKid, repoKeys, StoredVaultData(row["id"].s(), scope, row["summary"].s(), entries))
                }
            }
        }
        // A body's sealed texts, opened, in place of them.
        fun opened(kind: String, row: Any?, body: Any?): Map<String, Any?> = body.obj() + when (kind) {
            "facts" -> mapOf("content" to factOpen(rwKid, rwK(), row["id"].s(), body["content"].s()))
            "skills" -> {
                val version = body["version"].l().toULong()
                val files = skillOpen(rwKid, rwK(), rowScope(body), body["name"].s(), version, textMap(body["files"]))
                mapOf("files" to files.map { it.path to hex(it.bytes) })
            }
            else -> mapOf(
                "summary" to vaultSummaryOpen(rwKid, rwK(), row["id"].s(), body["summary"].s()),
                "entries" to body["entries"].arr().map {
                    it.obj() + ("content" to vaultEntryOpen(rwKid, rwK(), row["id"].s(), it["content"].s()))
                },
            )
        }
        for (kind in listOf("facts", "skills", "vaults")) {
            for (c in cases[kind].arr()) {
                val name = c["name"].s()
                if (c["gives"] == "refused") {
                    eq(fieldCode { reseal(kind, c["row"], held) }, c["code"], name)
                    continue
                }
                when (val got = reseal(kind, c["row"], held)) {
                    is ResealedRowData.Unchanged -> eq("unchanged", c["gives"], name)
                    is ResealedRowData.UnnamedRepo -> eq("unnamed_repo", c["gives"], name)
                    is ResealedRowData.Rewrite -> {
                        eq("rewrite", c["gives"], name)
                        eq(opened(kind, c["row"], Json.parse(got.body)), opened(kind, c["row"], c["body"]), name)
                    }
                }
            }
            for ((keys, code) in listOf(
                held + AccountKey("0123abcd", ByteArray(31)) to "bad_key",
                held + AccountKey(held[0].kid, ByteArray(32)) to "key_conflict",
                held.filter { it.kid != rwKid } to "unavailable_kid",
            )) {
                eq(fieldCode { reseal(kind, cases[kind].arr()[0]["row"], keys) }, code, kind)
            }
        }
    }

    println("kotlin conformance: $passed passed, ${failures.size} failed")
    failures.forEach { println("FAIL $it") }
    kotlin.system.exitProcess(if (failures.isEmpty()) 0 else 1)
}
