# End-to-end encryption: memory, skills, vault and credentials

How Atem keeps memory, skills, vaults and credentials unreadable to the relay and
everyone who can see its data: which keys exist, who holds them, how a device gets
them and how they are locked on disk.

What a credential is and who may use it is [credentials.md](credentials.md)'s; which
host gets a fact, a skill or a vault is
[memory-and-vault-scopes.md](memory-and-vault-scopes.md)'s. This document has the
formats and the checks under both.

**Not implemented:** signed memory, skill and vault writes and the revocation list
(build step 3), the check that a pulled row isn't older than what Atem holds
("Anti-rollback check on pulled rows"), and `atem cred add`. "Build steps", at the
end, says what each step number in this document means.

## Goal

The relay (station.agora.build) stores memory, skill files, vault entries
and credentials. Anyone who can see the server's data must see only
ciphertext, and anyone who controls the relay must not be able to read,
forge, swap or silently roll back what atems use:

- whoever operates the server, Coolify, or the Postgres container;
- database backups and dumps;
- Cloudflare, which terminates TLS in front of the relay;
- an attacker who breaches any of the above.

Only devices you verified, with keys Astation granted them, can read
content. Two kinds of data, one foundation:

| Data | Key | Who writes |
|---|---|---|
| Memory, skills, vault notes | account key `K` | any verified atem, and a manager's app |
| Credentials (`atem cred`) | one key per scope: `global`, a host, a project, a repo | any current manager's Astation app, with the owner's confirmation |

Both share the same trust root (Astation), device verification, sealed
device key, unlock policy and recovery kit, described once below.

Encryption is the only mode. A verified host never reads, applies or sends plain
text, and a device that isn't verified syncs nothing ("Injection into agents").

What the relay can still do, until signed writes and the anti-rollback check exist:
serve an older copy of a memory, skill or vault row, or change a row's unencrypted
fields. The threat model below has the details.

## Non-goals

- Hiding *that* data exists, its size, timing, which atem wrote it, or
  which device fetched which credential version.
- **What an agent does with a value.** `atem cred get` prints the value, and
  from then on it may end up in the agent's context, transcripts and
  provider logs. This is accepted.
- **Root or malware on a granted device.** While that device is unlocked it
  can read everything it was granted and write memory as that device.
  Grants per scope and revocation limit the damage.
- **Availability.** The relay can withhold data, including recent memory
  writes and invalidations. It can't read it.
- Encrypting Astation's own relay traffic (pairing, voice, tasks). This
  covers stored data and the key exchanges below.

## Threat model

| Attacker | Result | Why |
|---|---|---|
| Relay database dump, stolen backup | protected | Rows hold only ciphertext, keys sealed to devices, signed grants and statements, and HMAC'd names. No key that decrypts anything is on the server. |
| Relay operator or Cloudflare, actively malicious | partial (can deny service) | Key swaps fail the commit-then-reveal safety code; every key grant is signed; plain text is dropped; credential rows, manifests and the directory are signed, with counters and a floor on the host, so an older credential value fails. **Not implemented:** signatures on memory, skill and vault writes (step 3). See the rows on replay and rollback. |
| Relay hides an invalidation or a recent memory write | partial | A device that never saw the newer write can be shown the older one. This is withholding, not forgery, and it stays partial. A local invalidation is kept when a pulled row lacks it, and a skill's lower version is skipped. **Not implemented:** refusing an older state of other memory fields and of deletions (see "Anti-rollback check on pulled rows"). |
| Relay serves an older ciphertext of a record again, or changes its unsigned metadata (scope, repo hash, validity) | exposed until signed writes (build step 3) and the anti-rollback check | The associated data binds a ciphertext to its record and field only (`atem_client::rows`: a fact's id; the name of a skill's scope with its own name and version; a vault's id); nothing signs the metadata or the version, and pulled memory rows overwrite local ones without a version check (`sync::apply_pulled_memories`; see "Anti-rollback check on pulled rows"). |
| Valid pairing session on an unverified device | protected | Keys are sealed only to verified device keys, and an unverified device syncs nothing (no push, no pull, no vault). |
| Another non-root user on the box | protected | Files are 0600. The cred agent socket is 0600 and checks the caller's UID (`SO_PEERCRED`). |
| Copied disk, VM snapshot or backup of a box | protected but for the residual within W | The device keys are sealed (`device_keys.sealed`) by a storage key that only the host's custodians hold, each a copy kept at the Station and sealed to it ("Unlock custody (#234)"). The storage key changes at every unlock, and a custodian releases a copy older than W = 7 days only through a separate confirmation. The owner accepts the residual: within 7 days of a disk image, through a custodian the Station kept stale, with the owner's approval. What automatic unlock adds is in [credentials.md](credentials.md), "Unlock". |
| Removed device | partial | A manager removes it from the device list: the Station then serves it nothing, and the managers rotate `K` and the credential keys it held. **Not implemented:** its earlier writes being rejected by every device (signed writes and the revocation list, step 3). It keeps what it already read. Every value in its scopes is listed for rotation at the provider. |
| Root or malware on a granted device | exposed | Out of scope. Limited to what that device was granted. |
| A compromised current manager | exposed until it is removed | Any current P-256 manager signs credential statements, so hosts accept what it signs: it can replace a scope's entries with values of its choosing and set a scope's `ANTHROPIC_BASE_URL` to its own server, which then receives the provider credential of every `credentials`-mode session that resolves to that scope. A host refuses its statements once the host's committed device-list head includes its removal or demotion. Then rotate every credential it could reach. This is the trust a manager already holds: it can add devices (account-trust.md §3.5). |
| Stolen Mac | protected | Keys are in the Keychain and Secure Enclave behind Touch ID. Restore on a new Mac from the recovery kit. |
| Stolen recovery kit + control of the relay | delayed and visible | A recovery enrollment takes effect only 24 hours after each host first sees it (on the host's clock), every host lists it in its `welcome` and shows it locally, and any manager device can veto it from any host. |

## Decisions

| Topic | Decision |
|---|---|
| Memory encryption | Always on. The migration state of a key change is signed by a manager ("K rotation v2 (#234)"). |
| Injection into agents | Only what the host opened under a key it holds, and its own facts, reach agents. |
| Rollback and forgery of memory and skills | **Planned, not implemented:** signed writes (build step 3) and an anti-rollback check on pulled rows, together. |
| Performance | A requirement with budgets, set from measurements; a change that breaks one doesn't ship. See "Performance". |
| Credentials encryption | Always on. |
| Offline credential reads | Grants per device. A device decrypts on its own while Astation is offline; a read still needs the Station, which serves the statements and rows. |
| Credential grant granularity | Per scope: `global`, a host, a project or a repo (`credentials.md` "Scopes and keys"). |
| Who writes credentials | A manager's Astation app, with the owner's confirmation (credentials.md says which writes need none). Any current manager by the device list signs, whose P-256 `auth_key` holds `manage` at the host's committed head. |
| Who writes memory | Any verified device. **Not implemented:** a signature by that device on every write. |
| Signing key | Secure Enclave P-256 (or the platform keystore on phones). Each signature needs the owner's confirmation in Astation (Touch ID or Face ID, with the device password as fallback). Astation enforces it; the Secure Enclave key is bound to the device and can't be exported, but has no biometric flag of its own (adding the flag would mean new keys on every manager and a device-list change for each). |
| Device verification | Required once per device, before any sync: commit-then-reveal safety code, confirmed on **both** sides (`atem pair` asks for `y` or `n`, Astation asks for Touch ID). |
| One rule for every key | No key of any kind (`K`, scope keys, index key, storage key) goes to an unverified device. Every grant is signed. |
| Keys on disk (atem) | The device keys are sealed (`device_keys.sealed`) by a storage key held by the device list's custodians, rotated at every unlock ("Unlock custody (#234)"). No passphrase. |
| Unlock after reboot | A custodian releases the storage key: a person approves, or automatic unlock (credentials.md, "Unlock"). Unlock requests are signed by a per-device unlock-auth key. |
| Device key | atem's own X25519 key, generated fresh at verification, never the system SSH keys. |
| Credential names | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. Spelling kept for display; unique and looked up case-insensitively. |
| Forked repos | A fork is a separate repo, with a repo scope of its own. |
| Fetch log | The relay records (device, credential, version, time) for every credential fetch. Best effort: revocation treats every value in the device's scopes as exposed. |
| Recovery | One kit, one secret `R`, Astation's account recovery. A recovery enrollment waits **24 hours** on each host's clock unless a manager approves or vetoes it; the kit is replaceable (`set_recovery_key`). The kit holds `K` only: never storage keys, credential scope keys or index keys. See "Recovery kit". |
| `atem cred add` | Optional. **Not implemented.** |

## Keys

Astation is the root of trust: its managers' apps hold every shared key and hand
them to verified devices. Credentials have keys of their own, separate from `K`, so
holding `K` never opens a credential.

| Key | Type | Purpose | Held by |
|---|---|---|---|
| Account key `K` | 256-bit random, short id `kid` | Root of memory, skills and vault encryption: the AEAD key of `e1.` fields and the HMAC key of `h1.` hashes (directly, see below) | Astation Keychain; every verified device, sealed |
| Scope key | 256-bit random, one per credential scope, short id `kid` (8 lowercase hex) | Encrypts the rows of one scope: `global`, a host, a project or a repo | The custodian manager's keystore; granted devices, sealed |
| Index key | 256-bit random, short id `index_kid` (8 lowercase hex) | HMACs credential names and scopes, so the relay can look up rows without learning names | The custodian manager's keystore; every verified device, sealed |
| Signing key | P-256, Secure Enclave: a manager's device-list `auth_key` | Signs the device certificate (with its generation, `sign_gen`), `K`'s states and grants, unlock grants and every credential statement. All but the certificate name their `signer` and are verified with that manager's device-list `auth_key`, which must hold `manage` at the host's committed head | Astation only; atems pin the public half |
| Astation encryption key | X25519 | Covered by the safety code. The manager's device-list `enc_key` is the same key: custody copies, reports and push hints are sealed to it as the committed list gives it, never to the ceremony's copy | Astation Keychain, sealed by the Secure Enclave |
| Device key | X25519, generated on the device | Opens keys sealed to this device | The device only, inside `device_keys.sealed` |
| Device signing key | Ed25519, generated on the device | For this device's memory, skill and vault writes (**not implemented**, build step 3). It signs nothing else | The device only, inside `device_keys.sealed`; public half certified by Astation |
| Unlock-auth key | Ed25519, generated on the device | Signs unlock requests while the device key is still locked | The device, **unsealed** on disk (0600); public half pinned by Astation |
| Storage key | 256-bit random, one per device, replaced at every unlock | Seals `device_keys.sealed` on disk | Every custodian (a current P-256 manager), sealed to it through the Station ("Unlock custody (#234)"); agent memory while unlocked |
| Recovery secret `R` | 256-bit random | Root of recovery. See "Recovery kit" | The recovery kit only |

The shared core (`atem_client::credentials`) has the scope and index keys'
derivations, the grants that carry them and the statements; the cred agent
opens the keys from the grants a read carries and keeps them in memory only
(`src/memory/cred_keys.rs`).

How `K` is used:

```
e1. field = XChaCha20-Poly1305 under K itself            # memory, skills, vault
h1. hash  = HMAC-SHA256 under K itself                   # repo keys, content_hash
migration proof key = HKDF-SHA256(K, info = "atem-migration-proof-v1")
I_name    = HKDF-SHA256(index_key, info = "atem-idx-name-v1")    # empty salt, 32 bytes
I_scope   = HKDF-SHA256(index_key, info = "atem-idx-scope-v1")
```

`K` thus keys both an AEAD and an HMAC (different primitives, no known
interaction). Changing either to a derived subkey would
change every stored `e1.` ciphertext and `h1.` hash (relay rows, repo
names) and needs a migration. The one definition of the
`h1.` repo hash is `atem_client::repo`
(`repo_key_hash`, `repo_key_hash_from_mac`; designs/protocol/atem-client-bindings.md
"Repo keys"), which the cred agent calls.

```mermaid
flowchart TB
  subgraph AST["Astation · Keychain + Secure Enclave (Touch ID)"]
    SIGN["Signing key<br/>P-256, Secure Enclave"]
    K["Account key K"]
    PINS["Pinned device keys<br/>device, device signing, unlock-auth"]
  end
  subgraph CUS["Custodian manager (any current P-256 manager) · its keystore"]
    MSIGN["Device-list auth_key<br/>P-256"]
    IDX["Index key"]
    SD["Scope keys · global, dialf, …"]
  end
  subgraph RELAY["Relay · Postgres (untrusted storage)"]
    MEM["Memory / skills / vault<br/>ciphertext"]
    CT["Credential rows<br/>ciphertext + signature"]
    MAN["Signed manifest per scope<br/>+ signed scope directory"]
    GR["Signed grants<br/>keys sealed to device X"]
    STK["Storage-key copies<br/>sealed to each custodian"]
    BK["K backup (atem-k-backup-v2)<br/>sealed to the kit's public key"]
  end
  subgraph DEV["atem device"]
    DKS["device_keys.sealed<br/>device key + device signing key"]
    UA["Unlock-auth key"]
    PIN["Pinned signing key,<br/>committed device list"]
    AG["Cred agent<br/>unlocked keys in memory"]
  end
  K -->|encrypts| MEM
  SD -->|encrypts| CT
  MSIGN -->|signs| CT
  MSIGN -->|signs| MAN
  SIGN -->|certifies| DKS
  MSIGN -->|signs every grant| GR
  K & IDX & SD -->|sealed to verified device| GR
  STK -->|released by a custodian at unlock| AG
  UA -->|signs unlock request| STK
  DKS --> AG
  GR -->|opened by device key| AG
  PIN -->|verifies| CT
  REC["Recovery kit public key"] -->|HPKE seal| BK
```

**Scope keys are random, not derived.** One scope's key tells you nothing
about another's. Astation keeps the table `scope → (scope key, kid)` in
its Keychain. The relay knows a scope only as its `scope_hmac`:
`HMAC(I_scope, enc("global"))`, `enc("host", host_id)`,
`enc("project", project_id)` or `enc("repo", repo_key)` under the same key
(credentials.md "Scopes and keys"; "Credentials formats (build step 5)").

**Why the signatures.** A scope key keeps a value secret; it doesn't prove
who wrote it. Every device granted DialF holds DialF's scope key, so a
compromised laptop could encrypt a fake value, and the relay can seal a key
of its own choosing to any device's public key. So every credential row,
manifest and grant carries a manager's signature. (A memory write carries no
signature yet: build step 3.)

**Why not the system SSH keys.** They are often copied between machines,
which breaks per-device revocation. They often sit in `ssh-agent`,
a hardware token or a forwarded agent, which can sign but can't decrypt.
Using one key for both SSH login and decryption is bad practice. Rotating
an SSH key would silently cut off access. And the public half is published
at `github.com/<user>.keys`.

**One device key for every grant** is safe because each seal is real HPKE
with its own `info` (`atem-grant-info-v2` for `K`, `atem-cred-grant-info-v1`
for the index and scope keys: account, type, device, kid and scope), and its
signer, a current manager, signs a statement over the same fields plus a hash
of the seal's output, so a seal made for one purpose can't be opened as
another.

## Signed statements

Each statement starts with its own label, names the account, and is encoded
with the length-prefixed encoding in "Formats" (`atem-custody` is an r9 signed
object instead). A manager's statement names its `signer`, and a host verifies
it with the `auth_key` its committed device list gives that signer. The device
certificate carries a signing-key generation instead and is verified with the
signing key the ceremony pinned. The credential statements' exact fields are
in "Credentials formats (build step 5)". A label is never reused, a retired
one included (the test `every_domain_string_is_distinct` in
`crates/atem-client/src/domain.rs` lists them).

| Statement | Signed by | Fields | Purpose |
|---|---|---|---|
| `atem-account-state-v2` | a current manager's `auth_key` (P-256, `manage` at the host's committed head) | account, signer, mode (`enabling` / `on`), kid | `K`'s migration state for a kid; counts only for `kids[0]` of the newest `k_backup`, `on` over `enabling` ("K rotation v2 (#234)"). |
| `atem-device-verified-v1` | signing key | account, sign_gen, device_id, device_pub, device_sign_pub, unlock_auth_pub, transcript, epoch | Certifies a device after the safety code. `transcript` binds it to one ceremony (see "Verification"). `sign_gen` is recorded and `epoch` read; neither is compared with anything. |
| `atem-grant-v2` | a current manager's `auth_key` | account, signer, device_id, device_pub, kid, SHA-256(sealed key) | Proves a manager, not the relay, sealed `K` of a kid the newest `k_backup` lists to this host's device key (HPKE info `atem-grant-info-v2`). |
| `atem-cred-grant-v1` | a current manager's `auth_key` | account, signer, type (`index` / `scope`), device_id, device_pub, kid, scope_hmac, dir_counter (at least 1), SHA-256(sealed key) | Proves a manager, not the relay, sealed a credential key to this device, and raises the device's directory floor (`dir_counter`). |
| `atem-scope-directory-v1` | a current manager's `auth_key` | account, signer, counter, index_kid, [(scope_hmac, manifest counter, manifest_hash, current scope kid)] | Every credential scope that exists, each pinned to exactly one manifest (its counter, the SHA-256 of its statement and its kid), so a missing project scope can't be faked and no other manifest passes for the pinned one. |
| `atem-cred-row-v1` | a current manager's `auth_key` | account, signer, scope_hmac, kid, name_hmac, version, ct_hash (SHA-256 of the value's `c1.` text), name_ct_hash (SHA-256 of the display name's `c1.` text) | One credential version. |
| `atem-cred-manifest-v1` | a current manager's `auth_key` | account, signer, scope_hmac, kid, counter, [(name_hmac, version, ct_hash)] | Every credential in a scope; the counter never restarts for a `scope_hmac` (across `kid` rotations, and after the scope is removed and made again), and the directory pins the manifest by counter, hash and kid. |
| `atem-revoked-v1` | signing key | account, sign_gen, epoch, [device_id] | **Not implemented** (build step 3). Devices whose writes are rejected and whose grants are void. |
| `atem-mem-write-v1` | device signing key | account, device_id, record id, kind, scope, project_hmac, version or entry number, validity (valid_at, invalid_at, superseded_by), SHA-256(each encrypted field) | **Not implemented** (build step 3). One memory, skill or vault write, including invalidations. |
| `atem-unlock-request-v1` | unlock-auth key | account, device_id, boot_id, ticket (always empty), e_pub, nonce, time (Unix seconds), storage_kid | Asks the host's unlock custodians to release this device's storage key, sealed to the single-use `e_pub`. |
| `atem-custody` (an r9 signed object, label `atem-custody-v1`) | the host's `host_channel_key` (its `add_host`'s `host_key`) | account_id, genesis_hash, host_id, host_trust_gen, unlock_auth_pub, custodian {device_id, enc_kid}, epoch, storage_kid, prev_storage_kid, key_check, created_at, signed_at_head, sealed_hash | A copy of the host's new storage key for one custodian, sealed to its `enc_key`, kept by the Station ("Unlock custody (#234)"). |
| `atem-unlock-grant-v2` | a custodian's `auth_key` (P-256, `manage` at the host's committed head) | account, signer, device_id, storage_kid, SHA-256(request statement bytes), SHA-256(sealed storage key) | A custodian's answer to exactly one unlock request. |

## Devices

### Verification (once per device)

Verification uses commit-then-reveal, so a relay in the middle can't search
for two key sets that produce the same short code: it gets one guess with a
2⁻⁶⁰ chance.

1. atem generates a **fresh** device key, device signing key and unlock-auth
   key (never reusing the keys of an earlier verification),
   and a random 32-byte `nonce_a`. It sends only the commitment
   `C = SHA-256(enc("atem-verify-commit-v1", device_pub, device_sign_pub, unlock_auth_pub, host_channel_pub, nonce_a))` (atem-session-v1.md §R9.2 "Pairing").
2. Astation, having received `C`, sends its signing public key, its
   encryption public key, the recovery signing public key and a random
   `nonce_s`.
3. atem reveals its three public keys and `nonce_a`. Astation checks them
   against `C` and aborts on mismatch.
4. Both sides compute the safety code over the whole transcript:
   `code = base32(SHA-256(enc("atem-safety-code-v2", device_pub, device_sign_pub, unlock_auth_pub, host_channel_pub, astation_sign_pub, astation_enc_pub, recovery_sign_pub, genesis_hash, nonce_a, nonce_s)))[:12]` (§R9.2),
   shown as `7F3A-91C2-4D0B`.
5. **Both sides confirm.** `atem pair` prints the code and asks
   `Does the code on your Astation device match? Type y or n:`. Astation's dialog shows the same code and the
   device name; you confirm with Touch ID. Either side answering no aborts
   and discards everything. (Which credential projects a host gets is
   ticked afterwards, in the custodian's Devices sheet, and its grants come
   from the Station.)
6. Until both confirmations are in, atem's pins are **pending** and it
   fails closed: no grant is used and nothing syncs. They become final when
   atem has answered `y` **and** received an `atem-device-verified-v1`
   statement for exactly the keys it revealed **and this ceremony**: the
   certificate carries
   `transcript = SHA-256(enc("atem-verify-transcript-v1", C, nonce_a, nonce_s))`,
   and atem rejects one whose transcript differs from its own. A device
   that verifies again with the same keys can't be handed a recorded
   certificate from an earlier ceremony.
7. Astation pins the device's three public keys (in the Keychain, never on the
   relay) and sends the account's key items: the counting
   `atem-account-state-v2` and `atem-grant-v2`s of the listed kids to the
   revealed device key, each signed by a manager at the device list the
   certificate carries ("K rotation v2 (#234)", "`deviceVerified`").
   `deviceVerified` carries no credentials grant: the scope directory and the
   index and scope grants come from the Station (`GET device`), because the
   manager that verifies a host need not be the credentials' custodian.
8. atem checks the certificate (for its own keys and ceremony, signed by a
   custodian at the head it pins: Atem's reading R-15) and the device list
   before writing anything; if any check fails, nothing is saved. The key
   items are then handed to the cred agent, which judges each at the
   committed list: one refused is a warning, never a failed verification
   (a pairing during the account's recovery may carry items its signer
   can't yet sign at the pinned head), one pending is kept.
9. On a device's **first** verification with an Astation, atem drops the
   repo names stored for the account, unless another verification names that
   account. Only what arrives signed is kept.
10. If the host still lacks the current kid's `K` (or a state for it), the
    command says so (`This host doesn't hold the account key <kid> yet; it
    asks the managers, and one that is online sends it.`) and ends: it waits
    for nothing. The runtime's `key_needed` hint asks every custodian at the
    committed head, and one online answers over the host's channel
    (`host.keys`).
11. The runtime's first custody rotation gives the storage key of the new
    `device_keys.sealed` to the custodians ("Unlock custody (#234)").

**Re-verification.** Verifying again keeps the key book (it is the
account's): the applied states stay, and the `K` the old device keys held
is granted again to the fresh ones (every verification draws fresh keys).

```mermaid
sequenceDiagram
  autonumber
  actor U as You
  participant A as atem (SSH box)
  participant R as Relay
  participant S as Astation (Mac)
  A->>A: fresh device, device signing, unlock-auth keys + nonce_a
  A->>R: commitment C
  R->>S: C
  S->>R: sign_pub, enc_pub, recovery_sign_pub, nonce_s
  R->>A: sign_pub, enc_pub, recovery_sign_pub, nonce_s
  A->>R: reveal three public keys + nonce_a
  R->>S: reveal
  S->>S: check reveal matches C
  Note over A,S: both compute the code over the whole transcript
  A-->>U: atem pair shows 7F3A-91C2-4D0B, asks if the codes match (y or n)
  S-->>U: dialog shows 7F3A-91C2-4D0B
  U->>A: y
  U->>S: Touch ID
  S->>S: pin the device's three public keys
  S->>R: device-verified, account state, signed K grants
  R->>A: statement, state + grants
  A->>A: pins final only after y AND device-verified for its own keys
  A->>R: first storage key sealed to each custodian, signed
```

**Verification comes before any sync.** atem uploads memory sealed only once a
manager's state counts at its committed list; a verified host whose account
has no key yet, or no counting state, queues its sealed writes and never sends
plain text, so a hostile relay can't make a device upload plain text by
claiming the account is off. An unverified device syncs nothing ("This device
isn't verified. Run `atem pair` first.").

If a device key changes (reinstall, deleted files), Astation refuses grants
until you verify again.

### Sealing a key to a device

Every key travels as **HPKE (RFC 9180)**, base mode, DHKEM(X25519,
HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, which binds the ephemeral and
recipient public keys into the key schedule. For `K` the HPKE `info` is
`atem-grant-info-v2`'s and a manager signs the `atem-grant-v2` statement,
which adds `SHA-256(enc(encapped_key, ciphertext))` (the info can't contain a
hash of the seal's own output); the cred agent opens it only as "The host's
judgement of one item" says (a manager at the committed head, a listed kid,
this host's own `device_id` and pinned device key). The index and scope keys
travel the same way under `atem-cred-grant-info-v1` and the signed
`atem-cred-grant-v1` ("Credentials formats (build step 5)"). The relay can
carry grants but can't make one. `K`'s grants come with `deviceVerified` or
over the host's channel (`key_put`).

### Keys on disk (atem)

**The account keys `K`** are sealed in `device_keys.sealed` (one ring per
account, the newest first), but what may be used comes from the device list,
never from a stored mode ("K rotation v2 (#234)"): the cred agent reads the
committed list itself (`pairing/membership.json` with its freeze marker, fault
record and mirror, verified once and cached while those files are unchanged
and settled) and keeps the **key book** (the applied `atem-account-state-v2`s,
the pending items, the migration report and the retired kids) as `keys` in
`cred/state.json`. Its requests: `KeyStatus` (what counts, with this host's
`device_id` and pinned device key), `KeyReconcile` (the pending items judged
again: the runtime sends it when the committed head moves), `KeyPut` (a state
and grants judged at the committed head; a grant that passes is opened with
the device key and installed, `K` written to the sealed file before the book
forgets the grant, and one kid never names two keys: `key_conflict`) and
`MigrationReport` (kept for the counting `enabling` state). `Crypt` seals and
hashes only under the current kid while it may seal and opens only what
`KeyStatus::may_open` allows, else refuses with why (`no key yet`, `missing
key`, `waiting for state`, `key retired`) and the write queues. `ProjectRepos`
(a project's id and its `e1.` text) opens a project's repos document under the
same rule and returns the plaintext ([projects.md](projects.md) §3). A pending
item, or a key put while the agent is locked, waits (at most 8, 24 h): the
next unlock or committed head judges it again.

**Retired kids stay retired.** Besides the book, `cred/retired_kids.json`
keeps the kids an applied `on` retired, per account, only ever grown (under
`state.lock`, written before the book, so a book restored from an older copy,
lost or replaced never un-retires one; one whose content doesn't read is
rebuilt failing closed: every listed kid but the current one retired, for
good, so during a migration this host can no longer read rows under the older
kid (another host migrates them, or this one is paired again: `atem unpair`
resets the floor with the book); one that can't be read, an I/O error, fails
what would write it (a put, a raise: tried again), writes and wipes nothing,
and meanwhile `KeyStatus` and `Crypt` are served failing closed: every listed
kid but the current one retired); the agent wipes a retired kid's `K` from the
sealed file as soon as it holds it unlocked (rows under it were migrated
before the `on`); and while no state counts (a book lost or fresh) only the
current kid opens, until a manager's state counts again. A damaged book stops
`K` only (`keys_unreadable`) until the host is paired again: the next
verification sets it aside as `cred/keys.damaged-<ms>.json` and starts a fresh
one, and `atem unpair` resets the book and the floor (safe, since that pairing
draws fresh device keys and a fresh book opens only the current kid until a
manager's state counts over the channel, [R-19]).

Every file below lives in `~/.config/atem/cred/` (0700):

- `device_keys.sealed`: the device key, the device signing key and the account
  keys, encrypted with the **storage key**, whose only job is to protect that
  file.
- `unlock_auth_key`: an Ed25519 key, unsealed (0600). It can only *ask* for
  an unlock; a custodian still decides. A disk copy has it (accepted); the
  relay doesn't.

Properties:
- The sealed file alone is useless, and so is the storage key alone.
- The device keys never leave the box. A custodian holds only a key that opens
  one file on one machine.
- **The storage key rotates at every unlock.** The unlocked agent draws a new
  storage key, re-seals the device keys as `device_keys.sealed.next`, and
  promotes that file once every custodian holds the new key ("A rotation"). A
  copy of the disk no older than the window W = 7 days still opens through a
  custodian the Station kept stale, with the owner's approval; an older one
  only through the separate stale-key confirmation ("Old disk images: the time
  bound").
- Once unlocked, the device keys and every key they opened (`K`, index key,
  scope keys) live only in a small **cred agent**, like ssh-agent: a Unix
  socket at `$XDG_RUNTIME_DIR/atem/cred-agent.sock` (falling back to
  `~/.config/atem/cred/agent.sock`, never `/tmp`), 0600 with the caller's UID
  checked, `mlock`ed memory where the limit allows (see below), `zeroize`,
  no core dumps (`PR_SET_DUMPABLE=0`). The agent never hands out raw keys:
  callers ask it to decrypt, sign or compute an HMAC, and get only the
  result. It stays unlocked until it exits (a reboot, or the end of the
  user's login if the system kills user processes then) or `atem cred
  lock`, and survives atem upgrades so prompts come only after real
  reboots.

The OS keychain isn't used: Secret Service needs a desktop session and the
macOS login keychain is locked in SSH sessions, and most atems run over SSH.

**The sealed file and the cred agent.**

- `device_keys.sealed` is JSON `{version: 1, device_id, storage_kid, nonce, ciphertext}`:
  XChaCha20-Poly1305 under the storage key, associated data
  `enc("atem-device-keys-v1", device_id, storage_kid)`. `storage_kid` is 8
  lowercase hex characters, new at every rotation. After opening a file
  the agent requires its header `device_id` to be the pinned one and its
  `storage_kid` to be the one the custodian's grant released.
- The agent is the same binary, `atem cred-agent` (hidden), started on demand
  by the first command that needs keys and detached with `setsid`; it logs
  to `~/.config/atem/cred/agent.log`. It speaks newline-delimited JSON; every
  request carries `"v": 2` and any other version gets an error (an old agent
  left running after an upgrade says so; stop it and the next command starts
  the new one). It refuses peers whose UID isn't its own, sets
  `PR_SET_DUMPABLE=0`, and locks its memory with `mlockall` only when
  `RLIMIT_MEMLOCK` is unlimited or at least 512 MiB (Linux): with
  `MCL_FUTURE` every allocation past the limit would fail, and the usual
  default (8 MiB, or 64 KiB on older systems) is far too small, so on most
  machines it logs that it skipped the lock and keys could reach swap (use
  encrypted swap, or raise the limit for the user). The lock covers every
  page mapped then or later, and each page is locked as it is first touched
  (`MCL_ONFAULT`, Linux 4.4; an older kernel gets every page faulted in and
  locked at start): a page holds nothing until it is touched, so
  nothing the agent holds can reach swap, and the pages it never touches
  (most of the mapped executable) aren't read in just to be locked (F5,
  "Performance"). Memory counts as locked only when an `mlockall` call
  succeeded; any failure is logged ("mlockall failed (…); keys
  could reach swap"). Unit tests drive `lock_memory` through every path
  (locked as touched, the fallback, a failed fallback, another error, a
  limit too low), and the Linux CI test jobs raise `RLIMIT_MEMLOCK` so the
  real lock runs there. It never talks to the network: the
  CLI carries its messages to Astation, and the storage key never passes
  through the CLI in plain form. A key-file error never stops it from
  starting: it starts locked and logs the error.
- **One client and one connection per process.** Every caller in a process
  (each `EncryptionContext`, the knowledge and vault clients, the runtime's
  Astation link) shares one client per agent (keyed by its socket path and key
  directory), which sends one request at a time over one connection kept
  between requests; `running_agent` callers share another that never starts an
  agent. The agent serves any number of lines on a connection and drops one
  idle for 60 s. The client checks the build (`status`) once per connection,
  before its first request, since a new connection may reach a restarted
  agent. A connection idle for 30 s, or one the agent has closed, is replaced
  before anything is written on it. The request after a connection the agent
  closed after a reply fails with the error of a dropped connection, below, at
  once, and is never sent twice when it changes the agent. When a connection
  that had already answered at least once (the build check's `status` counts)
  drops after a request was written but before any byte of its reply, only a
  request that leaves the agent as it was (`Status`, `PublicKeys`, `Crypt`,
  `KeyStatus`, `KeyReconcile`, `ProjectRepos`, `CredHmacs`, `CredOpen`,
  `CredToken`, `CredKey`, `CustodyStatus`: `resendable` in `agent_socket.rs`)
  is sent once more on a new connection, at most once; for every other
  request, and for any request on a connection that never answered, the
  dropped connection is its error. Requests carry secrets, so once a
  connection's requests are answered the agent wipes everything they left in
  its read buffers (the whole allocation past any unread bytes); the client
  keeps no request or reply bytes between requests.
- **One thread (F5).** `main` runs `atem cred-agent` before any async
  runtime exists: the agent hardens itself (`mlockall` among it), sets its
  heap (below), and serves every connection on a current-thread runtime,
  with no worker threads (each would bring a 2 MiB stack and a malloc arena
  of its own, all locked). Requests are handled one at a time,
  under the agent's one lock: a request's decoding, `Crypt` and
  encoding run to their end before another request's start. Every
  connection's reads, writes and idle wait (the 60 s drop) are asynchronous,
  so a client that stalls (a frame or a line half sent, replies it never
  reads) holds up nobody, and a request waits about one request's work,
  within the request limits: a busy connection yields after at most 128
  reads or writes (tokio's cooperative budget), so one that pipelines small
  requests can have a few of them answered first (`perf_5b` measures both).
  The limits: a frame of 1 to 1,024 ops and 2 MiB, or 6 MiB
  for one op; an 8 MiB line. **The heap (glibc).** Blocks up to 32 MiB come from
  the heap, and it gives nothing back by itself until 64 MiB is free at its
  top (`M_MMAP_THRESHOLD`, `M_TRIM_THRESHOLD`), so a large request reuses
  the pages the one before it freed instead of faulting them in and locking
  them again; once 1 s passed with no request or reply of 128 KiB or more
  and no connection ending, the agent gives what is free back
  (`malloc_trim`). Every buffer that held plain text is wiped before it is
  freed. Under `mlockall` only the free top of the heap can go
  (the kernel keeps locked pages in the middle of it): a block still in use
  above freed ones, such as a connection opened while a large request was
  read, keeps them until it is freed and the next trim, at most about one
  large request's buffers. Elsewhere (macOS) the system allocator is left
  as it is.
- **No needless wait for an agent the client started.** A client that may
  start the agent (`autostart`) polls the new agent: short pauses at first,
  growing to 100 ms for an agent slow to start (the schedule is
  `START_POLLS_MS` in `agent_socket.rs`), up to 10 s overall. Ready is a
  connection accepted on the expected socket (the recorded one first), by a
  listener running as this user. A missing socket, a stale socket file
  (connection refused) and an agent still starting are "not yet"; a listener
  of another user is an error; no agent within the wait is an error ("the cred
  agent didn't start"; a held key-directory lock is named). The agent is
  spawned detached with no extra descriptor (a readiness pipe would change
  what the agent inherits). A client that finds an agent running, and every
  `existing()` client, spawns and waits for nothing.
- **Binary frames for `Crypt`.** A `Crypt` request goes only as a frame, on a
  connection whose build check found the frames this build reads: the agent
  names them in its answer to a `status` (`"frames": 2`). An agent that names
  other frames, or none, has to be restarted, and a client that checks no build
  can't send one. A frame is a 10-byte header (0xFF, which never starts a JSON
  line, a kind, the op count and the body length, little-endian), then the ops'
  fields, each text or file with its 4-byte length, the plain and the opened
  bytes raw (no base64, no JSON pass). Every other request stays on JSON lines,
  on the same connection. A request names 1 to 1,024 ops and at most 2 MiB, or
  6 MiB for one op alone (the batches `EncryptionContext` makes). Every length
  is checked before anything is allocated, each buffer is allocated once at its
  declared length, and a malformed frame closes the connection. A refusal comes
  back as the JSON response inside a frame. On the agent socket path, every
  buffer that held plain text, on either side, is wiped once over its whole
  allocation with `memset` followed by a compiler barrier (`asm!`, zeroize 1.9's
  `optimization_barrier`) that keeps the zeros, instead of zeroize 1.8's
  byte-at-a-time loop. Past the socket, what a caller makes
  of an opened value is not wiped (a fact or skill opened into a
  `String`, a queued op held while it is sealed ahead, a JSON body sent to
  the relay). Layout: `src/memory/agent_frame.rs`.
- **The agent's cached trust state.** `Crypt` and the key requests read
  `cred/state.json` only when the file changed since the last read: another
  device, inode, size, or modification or change time (with nanoseconds). A
  file changed less than 3 s before it was looked at is read again at every
  request (file times have a granularity, and a freed inode number can be
  reused by the next write), as is one whose metadata can't be read; a lock
  drops the cache with the keys.
- **Private writes.** Every key file and `cred/state.json` is written to a
  temp file with a name of its own (`.<name>.<pid>.<counter>.<random>.tmp`,
  0600, `O_NOFOLLOW`), fsynced and renamed. A writer that crashes leaves
  its temp behind, possibly holding key bytes, so each write first deletes
  this user's temps of the same file whose writer process is gone (or that
  are over an hour old), and the agent sweeps all its files' temps when it
  starts.
- **Agent lifetime.** The agent is detached with `setsid` but still runs
  in the user's login session. Where systemd-logind has
  `KillUserProcesses=yes` (some distributions' default), it is killed when
  that session ends. Where it isn't, the agent can outlive the user's last
  session, but logind still removes `$XDG_RUNTIME_DIR` (and the agent's
  socket with it) then: nobody could reach the agent any more. So every
  5 seconds the agent checks that its socket file is still the one it
  bound (same inode) and that `agent.socket` still names it; if not, it
  wipes its keys and exits, freeing the key directory's lock. Either way
  the next command starts a locked agent and `atem cred unlock` asks
  the custodians again. `atem cred lock` stops the agent too: it wipes its keys
  at once, stops listening, removes its socket and `agent.socket`, gives
  requests already in flight up to a second to finish, clears its pid and
  exits (`Lock` with `stop: true`). `loginctl enable-linger <user>` keeps
  the runtime dir, and so the agent, across logouts. Nothing is lost when
  the agent stops: the keys stay sealed on disk (or in the plain file before
  the first custody rotation completes).
- **One agent per key directory.** The agent takes an exclusive `flock` on
  `~/.config/atem/cred/agent.lock` for its whole life and exits if another
  agent holds it, so two login sessions with different `$XDG_RUNTIME_DIR`s
  never run two agents over one set of key files (each would rotate the
  storage key and strand the other's sealed files). It records its socket
  path in `~/.config/atem/cred/agent.socket` (0600, written atomically) and its
  pid in the lock file; clients try that path first, then their own
  session's, and still refuse a listener that isn't their user. A starting
  agent that finds the lock held waits up to 8 seconds for the holder to
  answer on its recorded socket (then it exits: one is running) or to go
  away (an orphaned agent exits by itself, see above). If neither happens,
  the starting agent and the client that started it print an error naming
  the holder's pid and the `kill <pid>` that stops it, but only when the
  lock is really held and (Linux) that pid's command line is `atem
  cred-agent` (the pid stays in the file after a crash and across reboots,
  so it could name an unrelated process); otherwise the error gives the
  `pgrep`/`pkill` lines. A clean agent exit clears the pid. The agent
  counts as orphaned only when its socket or `agent.socket` is gone
  (NotFound), the socket is another file, or `agent.socket` names another
  path; other errors (out of file descriptors, permissions) prove nothing.
  A relative `$XDG_RUNTIME_DIR` is ignored (treated as unset).
- **An agent from another build.** An agent keeps running the code it
  started with, across rebuilds and upgrades. Its status reply carries a
  `build` (the version plus the executable's mtime and size when it
  started). A command that may start the agent compares it with its own
  build once: a locked agent of another build holds no keys, so it is asked
  to stop and this build's agent started. An unlocked one is never
  restarted silently: the command warns that `atem cred lock`, then `atem
  cred unlock` switches to the new agent, keeps using the old one, and turns
  its rejection of a request it doesn't know into the same hint. `atem
  status` marks it "(started by another atem build; …)". Of another build's
  `status` a client reads only the build, whether it is unlocked, its storage
  kid and its frame version, so another field's change never makes it
  unreadable, and `atem pair` and `atem unpair` stop such an agent as `atem
  cred lock` does. Builds are compared for equality only: a dev build and the
  npm release of the same version differ, and neither counts as newer.
- **`home_astation`** in `cred/state.json` is the Astation the current keys
  were verified with; every pairing sets it. Its pinned signing key answers a
  verification. No storage key goes to it.
- **First sealing.** `atem pair` seals the fresh keys under a new storage key,
  also writes them to a plain `device_keys` file (0600, atomically), and hands
  the unlocked keys to the agent. The plain file stays until the first custody
  rotation completes. An agent that starts while it exists seals it under a
  fresh storage key (never the kid of the sealed file it overwrites, nor one
  custody records), except while a custody completion is unfinished or the
  host is locked by hand. So an agent that stops before the first rotation
  completes (a reboot, a crash) loses nothing. `atem cred lock` is allowed
  then too, but only a new pairing opens the host again. `atem status` flags an unlocked agent whose storage key the
  custodians don't hold yet ("storage key not yet held by custodians").
- **The custodians' rotation** keeps its state in `cred/state.json`'s
  `custody` object (the write log, the running rotation, who holds the
  current and kept files' keys, an alarm) with its floor
  `cred/custody_floor`, writes `device_keys.sealed.next` only after them, and
  promotes it once every custodian at the committed head holds the new key
  (the current file then `.prev`, deleted after a removal or demotion; a
  plain `device_keys` deleted at the first completion). See "The cred agent
  reads the list itself" and "Files across a crash".

**The account keys in the sealed file.**

- **The payload.** The encrypted payload of `device_keys.sealed` has
  `account_keys`: per account, the current `kid` and key and the keys it
  replaced (`previous`). The field is omitted when empty, so a file without
  keys reads as "no keys". A file that carries `account_keys` is written with
  payload `version: 2` (a file without them has payload `version: 1`; the file
  envelope is always `version: 1`), and the reader is strict: v2 requires
  non-empty `account_keys`, v1 must not contain them, any other version is
  rejected. Every path that re-seals the file carries the account keys.
- **Installing `K`.** `KeyPut` re-seals the file the agent holds the storage
  key for (and a running rotation's `.next`) under the same storage key: temp
  file, fsync, rename. `K` is used only once it is on disk. With a running
  rotation the `.next` is written first and the current file second; if the
  second write fails the put errors and memory holds no `K`. The old and the
  new file open with the same storage key, so no crash leaves a key only in a
  file nothing can open; at worst a newly installed `K` is missing, and the
  runtime asks for it again (the `key_needed` hint), since a `K` always
  arrives as a signed grant. A re-seal refuses a file whose storage kid isn't
  the one the agent holds.
- **The agent never hands out `K`.** No reply carries it. Callers send `Crypt
  { astation_id, ops }` and get the results in order. An op is a whole row:
  seal or open a fact, a skill version or a vault's text, or give a scope's
  fields under a named key (`src/memory/row_ops.rs`). The agent makes each
  with the shared core (`atem_client::rows`), the one definition of those
  formats. A row that can never open here (it doesn't authenticate, or is
  malformed) is answered so by itself, and the other ops of the request go on;
  a key this host doesn't hold fails the request. `Crypt` names the Astation,
  not the account: the agent derives the account from that one
  `cred/state.json` entry, so a caller can't pair one Astation's verification
  with another account's key. Requests may be pipelined (two requests in one
  write get two replies). `MAX_LINE` is 8 MiB. `EncryptionContext` batches a
  call site (a pull page, a push chunk, a migration chunk) into as few
  requests as a 2 MiB / 1024-op budget allows, always from a blocking thread
  (`cred_agent::blocking`); one op over 6 MiB fails with "… is too large to
  encrypt". The sealed payload is serialized into one exactly sized, wiped
  buffer, so no unwiped reallocation copy of `K` or the device keys is left
  behind.
- **When `K` can't be used.** An unverified device gets no context
  (it syncs nothing), so it never contacts the agent. A locked agent, or
  one without `K`, makes sync keep its changes queued and say why (`atem cred
  unlock`, or what the host waits for).
- **Repo names** (`h1.` hash -> repo key) live in `repo_names.json`
  by account (0600, no secrets); the hash itself is computed by the agent.
  Writes hold an `flock` on `repo_names.lock`; lock order is
  `cred/state.json` / trust lock first, then `repo_names.lock`, never the
  reverse. A corrupt file is renamed aside and reset (it holds no secrets); a
  version mismatch is an error.
- **Fresh-key verification.** The verification saves the pins and the
  device list, then hands `deviceVerified`'s key items to the agent
  (`KeyPut`), which judges them at the list just pinned. A
  failure after a saved verification is a warning, not an error.
- **Accepted costs.**
  - Before the first custody rotation completes, a restarted agent re-seals
    the plain `device_keys` under a new storage key and can't open the earlier
    sealed file, so a `K` installed since the pairing, and any previous keys,
    are lost and asked for again (the runtime's `key_needed` hint); older
    rotation history may not be re-grantable.
  - A `K` installed while the agent held keys opened from `.prev`, or one
    that reached only a `.next` later discarded, is lost when that file is
    replaced or deleted before the `K` reaches the current file. Only the
    current kid is asked for again; previous keys held only there may not
    be re-grantable.

### Unlock policy

Any custodian answers an unlock request ("Unlock custody (#234)"). "Deny and
revoke" from one of N custodians denies that request only, and its unsigned
`revoked: true` is only a hint: the host records one that came over the
Astation link, and names an r9 custodian's in the command's error ("Unlock
requests: the carrier"). Revoking the host is a `remove_host` entry, which
every custodian and the Station act on.

The unlock request is signed by the unlock-auth key and bound to its reply:

1. The agent creates a single-use X25519 key `E` and a nonce. atem sends
   `unlockRequest` with the statement `atem-unlock-request-v1` (account,
   device_id, boot_id, ticket, E_pub, nonce, time, storage_kid), signed by the
   unlock-auth key. `storage_kid` names the key that opens the sealed file on
   disk; `ticket` is always empty; `time` is Unix seconds. `boot_id` is
   Linux's `/proc/sys/kernel/random/boot_id`; on macOS it is empty, so a
   custodian can't tell a Mac's reboots apart by it. **Not implemented:**
   sending `sysctl kern.bootsessionuuid` on macOS.
2. The custodian checks the request ("A custodian's checks of an unlock
   request"), then applies the policy below.
3. If it releases, it seals the storage key named by `storage_kid` to `E_pub`
   and signs `atem-unlock-grant-v2` ("The grant back"). The agent opens it
   only if the request carries its own `E_pub`, nonce and storage_kid, the
   hashes match and the signer is a custodian at the host's committed head;
   `E` is used once. A relay that swaps `E_pub` breaks the unlock-auth
   signature; a replayed reply doesn't match a new request.

Policy:

- **The owner's prompt.** Unless automatic unlock answers, a custodian shows a
  prompt (Touch ID, Face ID or the passcode) with the host, when its copy of
  the storage key was made and its last release for the host. An unexpected
  prompt is the alarm. The choices are Approve, Deny, and Deny and revoke.
- **Automatic unlock** is [credentials.md](credentials.md)'s, "Unlock".
- **The host's lock state** is [credentials.md](credentials.md)'s, "Lock
  states". The cred agent keeps for whom its keys are open and since when;
  `cred/host_lock.json` keeps what of a lock outlives a restart: the newest
  lock statement the host applied, and a lock by command. While that
  statement has `locked` set, the agent refuses every grant
  (`locked_by_manager`) and the runtime asks the Station for a newer one.
  The agent itself removes the lock by command when it accepts a grant for
  the whole host; one still in the file means locked. No times are compared.

```mermaid
flowchart TD
  REQ["Agent after reboot:<br/>signed unlockRequest + E_pub + boot_id"] --> SIG{"A custodian's checks pass?"}
  SIG -->|no| DENY["Denied"]
  SIG -->|yes| AUTO{"Automatic unlock allowed?"}
  AUTO -->|yes| REL["Release storage key<br/>HPKE to E_pub, bound to request, signed"]
  AUTO -->|no| TID["Owner's prompt<br/>host, copy's age, last release"]
  TID -->|approve| REL
  TID -->|deny| DENY
  REL --> ROT["Agent rotates storage key"]
```

**Everything shares the unlock.** After a reboot, memory sync waits for
the same unlock as credentials, because `K` and the device signing key sit
behind the same sealed file.

### Unlock custody (#234)

The holders of a host's storage key follow the device list: every current
P-256 manager is a custodian. This section is **agreed with Astation** (Atem
#234 with 7777373284; #120 7727695614), but for what it marks as Atem's
reading. Custody runs on every host with a pinned device list.

The formats have one definition, the shared core's `atem_client::custody`: the
host builds the object, the Station checks it, and the Mac and the phones read
it through the bindings (`crates/atem-client-ffi/src/custody.rs`). The
bindings give the checks (a read's, a put's, a request's and a grant's), the
seal's `info` and the `key_check` check, and leave the HPKE open to the app:
the Mac's `enc_key` is derived from a Secure Enclave key. On the host, the
cred agent's part is `src/memory/custody.rs` and `custody_grant.rs`, an
unlock's run is `src/memory/custody_unlock.rs`, and the runtime's driver and
carrier are in `src/runtime/custody/`.

**Custodians.** At a device list's head, a custodian is a member that is
native and in effect (`MemberStatus::Active`: a `recovery_add` still pending
isn't), holds `manage`, and has a P-256 `auth_key`. That is
`Membership::current_manager_key`
(crates/atem-client/src/membership/mod.rs:1151) with a P-256 key. An Ed25519
manager, a native member without `manage`, a service and a browser grant are
not custodians. Each custodian's copy is sealed to its device-list `enc_key`
(X25519). The host judges the set at its committed head, the Station at its
own head, and a custodian at its own. Their heads can differ, and a
kit-restored manager's standing also depends on each judge's own clock: its
`recovery_add` takes effect 24 hours after that judge first saw it (§R9.5), so
for a while one may count it a custodian and another not.

**The object.** At each rotation the host writes one copy per custodian. A
copy is an r9 signed object (§R9.1) with a sealed part, the shape of an open
push hint (§R9.9), which the Station already verifies with the shared core
(`atem_client::push`): the same host key, suite and `enc_kid`.

```json
{"body":{"type":"atem-custody","v":1,"account_id":"acct-test-1",
         "genesis_hash":"<64 hex>","host_id":"host-a","host_trust_gen":1,
         "unlock_auth_pub":"<b64u, 32 bytes>",
         "custodian":{"device_id":"dev-mac","enc_kid":"<16 hex>"},
         "epoch":2,"storage_kid":"5c6d7e8f","prev_storage_kid":"4e5f6a7b",
         "key_check":"<64 hex>","created_at":1793264100000,
         "signed_at_head":{"seq":7,"hash":"<64 hex>"},"sealed_hash":"<64 hex>"},
 "sig":"<b64u>","enc":"<b64u>","ct":"<b64u>"}
```

| Field | Type and bound | What it is |
|---|---|---|
| `type`, `v` | `"atem-custody"`, 1 | |
| `account_id` | 1–128 bytes of UTF-8 | the device list's account |
| `genesis_hash` | 64 lowercase hex | the list's genesis |
| `host_id` | the list's id rule: 1–128 bytes of `[A-Za-z0-9._:-]` | the host's `add_host` `host_id`: its `atem_device_id`, the `device_id` its unlock requests name |
| `host_trust_gen` | integer, 1 to 2^53−1 | the generation of the host's newest `add_host`, whose `host_key` signs |
| `unlock_auth_pub` | base64url (no padding) of 32 bytes, Ed25519 | the host's unlock-auth public key, which signs its unlock requests |
| `custodian.device_id` | the id rule | the custodian |
| `custodian.enc_kid` | 16 lowercase hex | R9.9's `enc_kid` of the `enc_key` sealed to |
| `epoch` | integer, 1 to 2^53−1 | the host's custody epoch within its generation ("Order") |
| `storage_kid` | 8 lowercase hex | the sealed key's id, which `device_keys.sealed`'s associated data names |
| `prev_storage_kid` | 8 lowercase hex, never `storage_kid`; absent when there is none | the kid of the sealed file this key replaces; absent at a host's first sealing |
| `key_check` | 64 lowercase hex | `SHA-256(enc(["atem-custody-key-check-v1", account_id, host_id, u64(host_trust_gen), u64(epoch), storage_kid, storage_key]))`: lets a manager that receives the key another way (the bridge) check it against the host's signature |
| `created_at` | integer, 0 to 2^53−1, ms since the Unix epoch | when the host drew the key, on its delegated clock `D` (host-work-v1 §11.6: never back, with its floor), not raw wall time; a custodian compares it with its own clock ("Old disk images: the time bound") |
| `signed_at_head` | `{seq, hash}`: seq 1 to 2^53−1, hash 64 lowercase hex | the head of the host's committed list it judged the custodians at |
| `sealed_hash` | 64 lowercase hex | `SHA-256(enc([enc, ct]))` |

Beside the body there are exactly `sig` (64 bytes), `enc` (32 bytes) and
`ct` (48 bytes: the 32-byte key and its 16-byte tag), each base64url without
padding. The object is strict I-JSON with no other field. The body's `jcs`
is at most 4,096 bytes and the object at most 16 KiB (§R9.1); a copy is
about 1 KiB.

**In clear, and sealed.** The whole body is in clear. The Station reads
`host_id` and `custodian.device_id` for its slot, `host_trust_gen` and
`epoch` for its order, and the rest for its checks. Only the storage key is
sealed, and only the custodian opens it. Nothing in clear is secret: ids, a
public key, kids, an epoch, times and `key_check`, a hash of a 256-bit
random key, which confirms the key to whoever holds it and tells nobody
else anything. The kids and the epoch tell the Station when a host rotates,
which it sees from the puts anyway.

**The seal:**
- The suite: RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
  ChaCha20-Poly1305. It is the suite of `K` grants, unlock replies, push
  hints and host envelopes (crates/atem-client/src/hpke.rs:36); CryptoKit
  calls it `.Curve25519_SHA256_ChachaPoly`.
- The recipient: the custodian's `enc_key` in the host's committed list.
- The plaintext: the 32-byte storage key, raw.
- The `info`:
  ```
  enc(["atem-custody-seal-v1", account_id, genesis_hash, host_id,
       u64(host_trust_gen), unlock_auth_pub, custodian.device_id,
       custodian.enc_kid, u64(epoch), storage_kid,
       prev_storage_kid (the empty field when absent), u64(created_at)])
  ```
  `genesis_hash` and `unlock_auth_pub` are their 32 raw bytes, `enc_kid` its
  16 hex characters (as in R9.9's `info`), the ids and kids their UTF-8
  text, `u64` 8 bytes big-endian.
- The AAD: empty, as in every seal Atem makes or opens
  (crates/atem-client/src/push.rs:514,
  crates/atem-client/src/host_mail/seal.rs:140,
  src/memory/grant.rs:103). Everything the seal is for is in `info`, which
  HPKE folds into its key schedule, so a sealed part opens only under the
  body it was made for. The signature covers that body, which names the
  sealed part by `sealed_hash`. A reader opens with an empty AAD; a part
  sealed with any other doesn't open.
- `key_check`, `signed_at_head` and `sealed_hash` are under the signature
  alone, as an envelope's `signed_at_head` is (host-work-v1 §11.5): `info`
  can't hold a hash of the seal's own output.

**The signature:**
- The signing input is `enc(["atem-custody-v1", jcs(body)])` (§R9.1). The
  body's `type`, `atem-custody`, has the label `atem-custody-v1`, which
  nothing else uses.
- The key is the host's `host_channel_key`, Ed25519 (RFC 8032,
  `verify_strict`). Its public half is the `host.host_key` of the host's
  newest `add_host` entry (`HostRecord::host_key`,
  crates/atem-client/src/membership/entry.rs:153): the key Astation's
  carrier checks.
- Only the host's newest generation counts, for the Station and for every
  custodian alike. A copy of an older generation is refused, and the
  Station deletes it when the newer `add_host` commits. That is what makes
  "Reset (start over)" hold: after a reset's `atem pair`, nothing sealed
  under the old keys is released again. Pairing the host again (`atem
  unpair`, then `atem pair`), whose ceremony draws a new
  `host_channel_key`, is a new generation too: its first rotation seals
  the current key to the custodians under that generation ("The host's
  lifecycle").
- The cost: a pairing that fails after Astation appended the newer
  `add_host` deletes the old generation's copies too. That host must
  finish pairing, and its first rotation, before it locks, or it needs the
  reset.

**Order.** One host's copies are ordered by `(host_trust_gen, epoch)`,
compared in that order. Storage kids are random, so they never order anything.
- `epoch` counts the host's rotations within one generation, from 1. A
  newer generation (a new pairing or a reset) starts again at 1 and
  orders above every copy of the older one.
- A rotation's epoch is one more than the larger of two: the highest
  epoch in the host's write log for its generation, and the highest epoch
  of a copy a Station answer carried that verifies under the host's own key
  and is its own ("The host's reading of the answers"). The host writes
  the rotation's epoch and kid durably before its first put. A Station
  restored from a backup can't pull the epoch back: the write log is the
  host's own.
- A custodian keeps a **floor** per host, durably: the order and
  `SHA-256(jcs(body))` of the newest copy it read and opened. A copy below
  it is `stale`, one at it with another body is `conflict`, and one at it
  with the same body reads again.
- The Station puts no bound on a put's epoch. A bound tied to what it
  stored would pull a host back after the Station's own restore: the
  custodians' floors would refuse the lower epoch (`stale`), the host
  would be unlocked only through an older file (`.prev`), and after W
  every unlock would go through the stale-key confirmation. A forger who holds an image
  of the host can write any epoch; the write log's alarm catches it, and
  pairing the host again (`atem unpair`, then `atem pair`) starts a new
  generation, which orders above it.

**What a custodian checks when it reads a copy.** In this order; the first
check that fails decides, with the code the vectors use:
1. `malformed`: the object's shape or grammar above.
2. `binding`: `account_id` or `genesis_hash` isn't its verified list's.
3. `list_behind`: `signed_at_head.seq` is beyond its head. This comes
   before anything the head decides: a host paired at seq 12 is unknown to
   a custodian at 11. The check is unauthenticated, so it only triggers a
   fetch of the list, at most once a minute per host, then a new read.
4. `host_not_current`: no `add_host` of `host_id` is in effect at its head
   (never added, or removed since).
5. `host_trust_gen_not_current`: `host_trust_gen` isn't the generation of
   the host's newest `add_host`.
6. `bad_signature`: the signature doesn't verify with that `add_host`'s
   `host_key`.
7. `head_mismatch`: its entry at `signed_at_head.seq` has another hash (a
   forked list).
8. `not_for_this_device`: `custodian.device_id` isn't its own.
9. `not_a_custodian`: it isn't a custodian at its own head.
10. `not_for_this_key`: `custodian.enc_kid` isn't its `enc_key`'s.
11. `bad_sealed`: `sealed_hash` isn't `SHA-256(enc([enc, ct]))`.
12. `created_in_future`: `created_at` is more than 5 minutes ahead of its
    clock (a host clock ahead, or a forged date that would dodge the
    window).
13. `stale` or `conflict`: the copy is below its floor for the host, or at
    its floor with another body ("Order").
14. `open_failed`: the seal doesn't open (another `info`, a non-empty AAD,
    other bytes), or its plaintext isn't 32 bytes.
15. `key_check_mismatch`: `key_check` isn't the opened key's.

A custodian's clock, here and in its checks of a request, is the larger of
its wall clock and a durable high-water mark it raises at every reading, as
Atem's revoked-grants quarantine does (`runtime/journal/revoked_quarantine`).
So a clock set back doesn't reopen a window. A custodian clock once set far
ahead keeps its mark ahead, so every unlock through it takes the stale-key
path until real time catches up: a cost to availability only.

A custodian whose device list is frozen (a fork, §R9.4) reads at its last
committed head, as a custodian that is merely behind does: no check above
refuses a frozen list (Atem's reading; the core's verifiers that admit or
authorize refuse on a frozen list). A read releases nothing to anyone. A
custodian on a frozen list releases nothing: its request check refuses
`not_a_custodian` ("A custodian's checks of an unlock request").

Then it raises its floor to the copy and checks the copy against its
release log ("Old disk images: the time bound"). A custodian reads its copy of a
host at each unlock request for that host, and never decides from a cached
copy alone; it may read more often (Astation's cadence), and every read
raises its floor. It may keep the opened key in its keystore, deleting it
when its floor moves past it, when it loses `manage`, and when the host is
removed.

When a read fails with `stale`, `conflict`, `open_failed` or
`key_check_mismatch`, the custodian answers a request from its floor's
copy if it kept that copy's key (and the request names its kid), else with
`no_custody`. An `open_failed` or `key_check_mismatch` on a copy whose
signature verified means the host wrote a copy that doesn't open: a host
bug, or someone holding the host's `host_channel_key`. The custodian's app
reports it to the owner. `signed_at_head` also lets the app warn when a
removed or demoted custodian may still hold the host's current key: the
copy's head is older than that removal, until the host rotates.

**The Station.**
- **Writing.** A host has no account token. Its Station link (the relay or a
  routed one) is already bound to `host:<host_id>` by its route proof
  (§R9.7b), signed by the same `host_channel_key`. So the host writes over
  that link, as host senders' `mailbox_put` does:
  `{"type":"relay","op":"custody_put","request_id":"<uuid v4>","object":{…}}`.
  The Station answers
  `{"type":"relay","op":"custody_put_result","request_id","outcome","stored"?}`.
  The link's route proof is the put's credential; the slot is the object's
  `host_id` and `custodian.device_id`.
  - `outcome` is one of: `stored`, `unchanged`, `custody_conflict`,
    `custody_superseded`, or a refusal below.
  - `stored` is the object the slot holds after the put, verbatim; it is
    absent when the slot is empty.
  - **Relay only.** A paired host (a pinned list, device-list files that don't
    open while a pairing record exists, or the control feeds on:
    `app::paired_host_for`) connects only through the relay, and its custody
    puts go on its relay or routed link: the local link is for pairing
    (designs/astation-connection.md, "Connection order").
- **Reading.** A custodian reads
  `GET /api/remote/v1/logs/{genesis}/hosts/{host_id}/custody/{device_id}`.
  - It is authorized per custodian device: the caller authenticates as
    `{device_id}`, and an account token alone isn't enough. The custodian
    signs a short-lived Station challenge with its `auth_key`, under the
    label `astation-custody-read-v1`. This is a routine signature with no
    owner confirmation: one there would mean two prompts per unlock. The
    label is reserved in §R9.1; the challenge's format is Astation's.
  - The answer's body is the stored object's exact bytes, as put
    (`application/json`). With no copy, it is 404 `custody_not_found`.
  - Listing a custodian's slots across hosts is Astation's.
- **A put's checks**, in this order:
  1. `malformed`, as read step 1.
  2. `not_this_host`: `host_id` isn't the host the link proved.
  3. Read steps 2 to 7 at the Station's head of the link's account, step 3
     as `head_unknown`.
  4. `not_a_custodian`: `custodian.device_id` isn't a custodian at the
     Station's head. `not_for_this_key`: `custodian.enc_kid` isn't that
     member's `enc_key`'s.
  5. `bad_sealed`, as read step 11.
  6. The order against the slot's copy ("Order"):
     - `custody_superseded` (409): a lower order;
     - `unchanged`: the same order and identical bytes (the same
       `jcs(body)`, `sig`, `enc` and `ct`), a retry;
     - `custody_conflict` (409): the same order, other bytes.
  7. `stored`: the slot was empty or held a lower copy, which this one
     replaces. No bound applies to the epoch ("Order").
- **Deletion.** The Station deletes a copy when its custodian stops being a
  custodian (removed or demoted), when the host is removed, and when a newer
  `add_host` of the host commits. It can't open a copy, so it stores one whose
  seal or `key_check` is wrong; the custodian refuses it.
- **In the shared core**: `custody::station::put_check` (the checks above in
  their order, then the order against the slot's copy, with the slot's object
  after the put; `slot_of` names the slot before the Station looks it up),
  `custody::station::keeps` (the deletions, judged at the Station's head),
  `custody::reference`'s `ReferenceStore` (the Station's store as a pure state
  machine, the one model the Station and Atem's fake Station follow), and the
  frames in `control::relay` (`CustodyPut`, `CustodyPutResult`, `ToStation`
  and `ToHost`): strict as every relay message (262,144 bytes before any
  parse); `stored` never `null` (the vectors' `"stored": null` is test
  notation). For any strict I-JSON object `malformed` is an outcome the
  Station answers; a frame whose object isn't one (a duplicate key, a
  fraction, not an object) is one it drops unanswered. The bindings export
  them with the rest of custody (`relay_decode_to_station`'s `CustodyPut`,
  `relay_decode_to_host`'s `CustodyPutResult`, `relay_custody_put`,
  `relay_custody_put_result`; atem-client-bindings.md "Unlock custody
  (#234)"). **Atem's readings, for Astation's agreement:**
  - **One atomic step per slot.** `put_check` is a pure judgment of the
    bytes the Station read from the slot. The Station makes the read, the
    judgment and the write one atomic step per slot: a compare-and-swap
    (write only if the slot still holds exactly the bytes judged, else
    read and judge again) or the slot's row locked from read to write; so
    are its deletions; a commit at another head than its judgment's is
    judged again. Otherwise two puts for one slot (two relay
    replicas, a retry racing its original) both judge the same slot and
    both answer `stored`, and the later write can leave the lower copy
    while the host read `done` for the higher: a rotation completes that
    the custodian doesn't hold. `ReferenceStore::put` is one step;
    `judge` and `commit` (the compare-and-swap) are the two halves a store
    whose read and write are apart runs.
  - (R6) A put that doesn't read (`malformed`) names no slot, and one for
    another host (`not_this_host`) names none of the link's host: neither
    answers with a `stored` (another host's slot is read only per
    custodian device, by its `GET`), and the result's reader refuses one
    that carries it. Every other refusal carries the slot's copy when the
    slot holds one.
  - (R7) A slot whose bytes don't read as a copy of the put's own slot
    (the Station's store, never the wire) counts as empty: a put replaces
    it, and the answer says so (`PutAnswer::slot_unreadable`) for the
    Station to log. The deletions judge such bytes by their slot, which
    the Station holds without reading them (`keeps`): deleted with the
    slot's custodian (removed or demoted) or host (removed), as a copy is;
    kept and logged only on a live slot, where only the generation can't
    be judged and the host's next put replaces them. Deleting them on a
    live slot would delete every copy an older core stored, at the next
    head, if a later core read them more strictly.
  - (R9) The frames read `object` and `stored` only as JSON objects, kept
    as their exact text; their own checks are `put_check`'s and the
    host's.
  - (R10) `outcome` is exactly one of the put's 15: any other is a frame
    the host drops, and it puts again (a later outcome needs both sides'
    pins).
  - (R11) The order's four outcomes carry `stored` (the slot holds a copy
    after them); without it the frame is refused.
  - No refusal frame for a put: a put on a link that proved no route gets
    no answer, and the host puts again after its proof.

**The host's reading of the answers.** The Station is trusted for availability
only, so its answers move nothing unless they carry a copy the host can check.
- The host keeps a durable **write log**: for each copy it puts, its
  generation, epoch, kid and `sealed_hash`, written before the put.
- An answer counts only through its `stored` object, and only once that
  object verifies under the host's own newest `add_host` key (read steps 1
  to 7, at the host's committed head). An answer without
  one, or with one that doesn't verify, changes nothing: the host puts
  again later.
- **Done.** The custodian's put is done when the verified object is in the
  write log with this rotation's generation, epoch and kid. That covers
  `stored`, `unchanged`, and a `custody_conflict` naming another sealing of
  the same rotation (an earlier put whose answer was lost, sealed again by
  a restarted runtime).
- **Its own.** A verified copy is the host's own only if it is in the
  write log, or its `key_check` equals the one the host computes over a key
  it holds: the current file's key while unlocked, and `.next`'s during a
  rotation. A kid alone proves nothing: kids are in clear in every stored
  body.
- **The next epoch.** When the verified object is its own but not this
  rotation, the host starts the rotation again at one more than the larger
  of its write log's highest epoch and that object's ("Order"). That covers
  `custody_superseded` after its `cred/state.json` came back from a backup
  (the copy's `key_check` matches the current file's key), and a
  `custody_conflict` naming another kid of its own at this epoch.
- **Alarm.** The host raises an alarm (runtime.log, `atem status`) and
  requires pairing again in three cases (let running work finish, then `atem
  unpair`, then `atem pair`):
  - a verified copy it never wrote, which means its `host_channel_key`
    leaked;
  - a copy naming a kid it holds with any other `key_check`: a forgery,
    such as the current kid at epoch 2^53−1 with a garbage key, which would
    otherwise take its epoch past the end and move the custodians' floors
    to a key that opens nothing;
  - a next epoch beyond 2^53−1.

  The new generation orders above any epoch a forger wrote.
- **In the shared core**: `custody::answers::read_answer` over an answer's
  outcome and `stored`, the put it answers (`PutRef`), the write log
  (`WriteLog`, whose highest order survives the pruning to the running and
  last complete rotations; `next_epoch`, none past 2^53−1) and the keys the
  host holds (`HeldKeys`, wiped, never shown): `done`, `next_epoch`, `alarm`
  (never written, a forged `key_check`, an epoch overflow) or `retry`
  (`AnswerAction`). A copy the log holds that names a kid the host holds with
  another `key_check` is the second alarm, not `done`: the host's own sealed
  part re-signed under a key check that opens nothing. **Atem's readings**
  (host-side, no wire change):
  - (R12) A refusal moves nothing, whatever `stored` it carries: a
    refusal's `stored` is the slot's copy, which may be below the put.
  - (R8) Done is the put's own custodian's: an answer whose `stored` is
    this rotation's copy for another custodian (only a Station answering
    with another slot's copy, or a host matching an answer to the wrong
    put) moves nothing.
  - A copy below the put's order moves nothing: no honest Station answers
    so (`stored` carries the put itself, `unchanged` and
    `custody_conflict` a copy at its order, `custody_superseded` a higher
    one). Read as above, the host's own copy the log's pruning dropped
    would read as never written, a false alarm at a Station's will.
  - A copy of another generation than the put's moves nothing: the put is
    an older generation's, answered after the host's own `add_host` moved;
    no epoch is computed across generations.
  - For the runtime and the agent: a rotation the host abandons (restarted
    at the next epoch, or after an alarm) retires its puts' request ids,
    so their late answers are drained, never read. Such an answer is
    consistent with its own put, and once the log's pruning dropped that
    rotation's entries, its copy would read as never written.

**Unlock requests: the carrier.** A locked host asks every custodian at its
committed head at once; the first valid grant wins.
- **The notice.** The host signs one `unlock_requested` push hint per
  custodian (§R9.9, a body of type `atem-push-hint`, under
  `atem-push-hint-v1`). Its body is:
  ```
  {"type":"atem-push-hint","v":1,"kind":"unlock_requested","state":"open",
   "account_id","genesis_hash","host_id","host_trust_gen","unlock_id":"<uuid v4>",
   "created_at","expires_at","recipient":{"device_id","enc_kid"},"sealed_hash"}
  ```
  - `expires_at` is `created_at` + 300,000 ms.
  - The sealed part goes to the custodian's `enc_key`. Its `info` is
    `enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
    u64(host_trust_gen), "unlock_requested", unlock_id, u64(created_at),
    u64(expires_at), device_id, enc_kid])`, and its plaintext
    `jcs({"request_hash": "<64 hex>"})`.
  - Once the unlock ends (`granted`, `denied` or `expired`) the host signs
    one resolved hint, with `state: "resolved"`, `reason` and
    `resolved_at` and no recipient or seal. It closes every other
    custodian's prompt. A retry is a new unlock; when the run ends, the
    host signs a resolved hint for both `unlock_id`s, so every prompt
    closes (no field links the two).
  - Identity, acknowledgment and resending are an open hint's. The ack
    entry is `{"kind":"unlock_requested", account_id, genesis_hash,
    host_id, host_trust_gen, unlock_id, state, device_id?}`, `device_id`
    on opens only; notifications collapse on `unlock_id`.
  - In the shared core it is one of `atem_client::push`'s three
    episode hints (`push/episode.rs`; the others are `key_needed` and
    `cred_requested`): `UnlockHint` (its signer, verifier and opener, in an
    open approval hint's order), `UnlockPlain`, the book, the outbox and the
    relay ledger, and `HostUnlock` (each custodian hinted once, its resolved
    hint once); session-v1 R9.9. **Atem's reading, for Astation's
    agreement:** a hint signed later for a custodian promoted while the
    unlock is open carries its own `created_at` and the unlock's
    `expires_at`, so a verifier takes any window after `created_at` of at
    most 300 s (the first hints' is exactly 300 s); the relay's 120 s skew
    bound at first receipt then takes it.
  - **Desktop first.** Under the owner's rule (Astation #327), the Station
    may hold a hint's delivery to a phone for up to 60 s while a desktop
    custodian is active. That leaves 240 s of the 300 s, which is fine.
- **The fetch and the answer**: as `host_enc_key_get`, a fresh `id` per request,
  `re` on each answer, errors session-v1 §7's `error{re, code, detail?}`,
  no `request_id`: the `unlock_id` is the idempotency key. The custodian
  opens a channel to the host and sends `unlock_get{id, unlock_id}`.
  - The answer is `unlock_pending{re, unlock_id, request, signature, ask}`:
    the `atem-unlock-request-v1` bytes and the unlock-auth signature,
    standard base64, and who asks ([credentials.md](credentials.md),
    "Unlock"). The custodian checks that the request bytes' SHA-256 is the
    hint's `request_hash`, and that the request names the host the channel
    is to.
  - It answers with `unlock_answer{id, unlock_id, grant | denied}`, exactly
    one of the two: `grant` has `unlockGrant`'s shape (`grant`,
    `encapped_key`, `ciphertext`), and `denied` is `denied{code, reason,
    revoked?, held?}`; `held` is `{storage_kid, epoch}`, and `reason` 1 to 256
    bytes of UTF-8 with no control, format, line or paragraph separator
    character (the service-text rule).
  - A byte-identical resend of an answer (a fresh `id`, the rest the same)
    gets the outcome its first copy got, so a lost `unlock_result` doesn't
    read as `ended`. **Atem's readings, for Astation's agreement**
    (session-v1 R9.15, R31 and R39): "byte-identical" is the same JSON
    content (key order, white space and string escapes aside); and the host
    keeps every unlock it asked about known, with the outcomes it gave,
    until at least its `expires_at` + 300 s, whatever ended it, recording
    final judgements only, so a resend of the grant that ended an unlock
    gets `accepted` and a late answer `ended`, never `stale_target`.
  - The client core checks the fetched request against the hint's
    `request_hash` (`Attached::send_unlock_get` takes what the custodian
    opened from the hint), so no app has to.
  - In the shared core: `atem_client::session::unlock` (the
    four ops' builders and readers, `may_unlock`, the answer's digest and
    the host's `AnswerMemo`, the refusals), `principal::Need::Unlock`,
    `connect::Attached::send_unlock_get`/`send_unlock_answer`; session-v1
    R9.15, with Atem's readings there (the host's order of refusals, the
    owner's denial `accepted`, a grant's shape alone being the wire's,
    `revoked` and `held` kept as sent). Vectors in
    `r9-vectors-push-hint.json` (`unlock_*`), checked independently by
    `scripts/check-r9-vectors.py`.
  - **What ends an unlock.** Only a grant, the owner's denial (`code:
    "owner_denied"`) or expiry ends an unlock: the owner's one authenticated
    decision (Astation #327). A custodian's automatic refusals (`no_custody`,
    `storage_kid_not_current`, `not_a_custodian`, `time`, `bad_request`, and
    `copy_too_old` outside the stale-key path) are recorded, and `atem cred
    unlock` shows them, but the unlock stays open for the other custodians. So
    a just-promoted custodian with no copy can't end an unlock before the
    owner answers elsewhere. `custody::unlock::UnlockRun` is the host's record
    of one unlock (`DeniedCode::ends_unlock`: only `owner_denied`). Atem's
    readings, for Astation's agreement: `revoked` counts only beside
    `owner_denied`, and is kept with the custodian that sent it (an unlock's
    paths, below, say what the host does with it); a `denied.code` the core
    doesn't know is no answer, so never ends one; the record keeps one refusal
    per request and custodian, its latest, so no custodian can grow it; a
    grant ends the unlock only once its step 5 is complete, the sealed file
    that carries its kid opened with its key (a key that opens `E`'s seal but
    not the file is `refused`, and the unlock stays open).
  - The host replies `unlock_result{re, unlock_id, outcome}`, where `outcome`
    is `accepted`, `recorded` (an automatic refusal), `refused` (a grant
    that didn't verify) or `ended` (another custodian's grant came first,
    the owner denied it elsewhere, or the unlock expired).
  - Only a custodian at the host's committed head may call these ops;
    everyone else gets `forbidden`, and an unknown or ended `unlock_id` gets
    `stale_target`.
  - The feature is `host.unlock`, listed in every welcome on a host with a
    pinned list.
  - A custodian promoted while an unlock is open may call `unlock_get` for
    it. The host resends the hints when its custodian set changes, so the
    new custodian is asked too.
  - On a frozen or held list, push is suppressed and remote channels are
    fenced (§R9.4, §R9.9). Then only the Astation-link path to a custodian
    (below) can carry an unlock.
  - On the host, `R9Host` lists `host.unlock` while custody runs and
    refuses the ops in `host_enc_key_get`'s order; the bridge's carrier
    (`runtime/custody/carrier.rs`) answers them from the unlock's run
    (`unlock_pending` from the request's exact bytes; a grant judged by the
    cred agent off the pass, one at a time, its `unlock_result` held until
    then; a host fault `refused` and recorded nowhere; while a grant of the
    run is with the agent no other end is final, and one the agent
    accepts ends the run `Granted` whatever else waited, an owner's denial
    held meanwhile then `ended`) and hands `HostPush` each
    unlock's hints (the first only while Atem's link carries relay
    messages, within 120 s of the request; a custodian promoted mid-unlock
    hinted at the next pass, a demoted one no more; the resolved hint at
    the request's expiry or the run's end, both of a retry's). Session-v1
    R9.9 and R9.15, "The host".
- **An unlock's paths** (`atem cred unlock`'s, a session's, or one a manager's
  app began with `unlock_begin`).
  - It asks every custodian through the hints.
  - When the paired Astation is a custodian at the committed head (its pinned
    `astation_sign_pub` a custodian's `auth_key`) and its link is
    authenticated, it also sends `unlockRequest` on that link, with the run's
    `unlock_id`, so that Astation shows one prompt for both paths and the
    resolved hint closes that prompt as well, and with the unlock's `ask`, as
    `unlock_pending` carries it.
  - On the link, `unlockDenied` has the same `code` and `held`, and the same
    rule applies: only `owner_denied` ends the unlock.
  - The first grant that verifies wins; later ones are ignored.
  - It shows each recorded refusal as it comes (the custodian and the
    code). With no link and no hint delivered within 300 s, the command
    says so.

  One run (`src/memory/custody_unlock.rs`,
  `src/runtime/custody/{unlock,carrier}.rs`, `custody/unlock_pass.rs`) serves
  the whole host and one each session, each shared by the link and the r9
  carrier (`Unlocks`, the core's `UnlockRun` with each request's exact bytes,
  the memo, the hints' orders). The command starts the run and its hints at
  once; it asks for the paired Astation's link without waiting for it and,
  when that Astation is a custodian, sends the requests still open on the link
  once it is up (the retry's too). It waits until the unlock ends (a grant,
  the owner's denial, or expiry: 300 s from each request's `created_at` on the
  host clock), with no Astation link at all, and when the paired Astation
  isn't a custodian (the hints alone); a link that closes ends only its own
  path. Refusals recorded on either path are shown as they come. A
  `storage_kid_not_current`, on either path, whose `held` kid a file of the
  host carries is asked again once as a new unlock; a retry the agent can't
  begin is shown, and the unlock goes on.

  The run is told of a grant only once the cred agent accepted it (its key
  opened the sealed file: "The grant back" below). A grant that answers no
  request of the run is skipped; one that isn't v2, or that the agent refuses,
  is shown and the wait goes on. An `unlockDenied` answers the request its
  `unlock_id` names, when Astation echoes it; without it, the oldest request
  still waiting on the link (one waits at a time). The link's `revoked` flag
  is recorded in `cred/state.json` before the run judges the denial, whatever
  its code: `atem status` shows it, and `atem pair` refuses until `atem
  unpair`. An r9 custodian's "Deny and revoke" is named in the command's error
  only and isn't recorded: its `remove_host` entry is the revocation (Atem's
  reading, for Astation's agreement).

  The agent is bound to the pairing as the command started (a grant after
  `atem unpair` is dropped), not to a link. With no custodian at the committed
  head (or no list) it stops at once with the reset steps. At expiry it names
  the recorded refusals; with none, and no link used and no hint the relay
  acknowledged, it says no custodian was reached. **A runtime restart ends the
  unlock**: the record is in memory, the command runs inside the runtime and
  ends with it, and the agent's `E` of it is dropped by the next unlock's
  begin. A run that ends otherwise than with a grant (the owner's denial,
  expiry, the command gone) has the cred agent drop its `E`s at once
  (`custody_unlock_end{requests}`, naming the run's requests), so no
  single-use key outlives its unlock.

**A custodian's checks of an unlock request.** `atem-unlock-request-v1` has
account, device_id, boot_id, ticket, e_pub, nonce, time, storage_kid, signed
by the unlock-auth key. A custodian that didn't verify the host never pinned
that key, so it takes `unlock_auth_pub` from the copy it holds, which the
host's device-list key signed. Before any prompt it checks, in this order:
1. `not_a_custodian`: it isn't one at its head.
2. `bad_request`: the request isn't an `atem-unlock-request-v1`.
3. `no_custody`: it holds no copy for the request's `device_id` (read now,
   as above).
4. `bad_request`: the signature doesn't verify with the copy's
   `unlock_auth_pub`, or the account isn't its list's.
5. `storage_kid_not_current`: the request's `storage_kid` isn't the
   copy's. A custodian never releases another kid. The refusal names the
   kid and epoch it holds (`held`), for the host's one retry.
6. `time`: `time` is more than 300 s from its clock.
7. `copy_too_old`: the copy's `created_at` is more than W before its
   clock ("Old disk images: the time bound"). Past this point it releases
   only through the stale-key confirmation, and an automatic unlock never does.

Each refusal above is a `denied.code`, recorded by the host and never
ending the unlock. Then it asks the owner (Touch ID, Face ID or the
passcode, as its platform offers), showing the host, the copy's
`created_at` and the last release it logged for the host. The owner's
denial is `owner_denied` ("Deny and revoke" too, with `revoked`), and ends
the unlock. Every grant needs a fresh confirmation: §R9.6's
5-minute reuse (rule 3) never applies, and the shared core signs grants
under a `SigningPurpose` that asks every time, as for credentials. The only
exception is an automatic unlock inside W, under the five conditions of
[credentials.md](credentials.md), "Unlock". The stale-key
path needs a second, distinct confirmation, after the first. It shows the
key's age and is never remembered, batched or reused.

In the shared core `custody::unlock::check_request` runs the seven checks in
this order and gives the `Verdict` with the confirmations it takes (`prompt`:
fresh; `stale_key_prompt`: fresh, then the stale-key confirmation with its
facts, only through the stale-key path beyond W), or the `DeniedCode` (with
`held` for `storage_kid_not_current`). The verdict `auto_release` (no
confirmation, never beyond W) is `custody::unlock::check_request_auto`'s
alone: checks 1 to 6, then the five conditions, the last of them W; the first
that fails sends the custodian to its owner. The request is
`custody::unlock::UnlockRequest`, the one definition the host's `src/memory/`
re-exports. A request's `time` is compared at the millisecond: exactly 300 s
and exactly W still pass. **Atem's readings, for Astation's agreement:**
- **A frozen list.** A custodian whose own list is frozen (a fork, §R9.4)
  releases nothing: step 1, `not_a_custodian` ("it isn't one at its head":
  its head isn't settled), before anything else, as the core's verifiers
  refuse on a frozen list. It is recorded and never ends the unlock, so the
  owner can answer on a custodian whose list isn't frozen. Its read of a
  copy still judges at the committed head; the host still accepts grants
  on a frozen list ("The cred agent reads the list itself"). The cost, to
  weigh: a fork across the account, every custodian's list frozen, keeps
  every locked host locked until a manager reconciles the list.
- **What "an `atem-unlock-request-v1`" is,** to a custodian. Beyond the label
  and the nine fields: `account` 1 to 128 bytes of UTF-8, `device_id` the id
  rule (a custodian serves only hosts its list holds), `boot_id` at most 128
  bytes with no control, format (bidi, zero-width), line or paragraph
  separator character (a custodian shows it; the display rule of the Station's
  service texts, blank allowed), `ticket` empty, `e_pub` 32 bytes and no
  low-order point (no seal can be made to one: refused at step 2, before any
  prompt), `nonce` 32 bytes, `time` 8, `storage_kid` 8 lowercase hex; at most
  1 KiB, checked before decoding. There is one reader
  (`UnlockRequest::parse`): the host reads its own request in flight with it
  too, since its device id, its `atem_id`, is ASCII only (atem-identity.md).
- **The copy held** is the body of the copy the custodian's read accepted
  now (or a handoff's bridged copy). The core takes no body on trust: step
  3 is `no_custody` unless the copy is one a read would accept at the
  custodian's head now: its account and genesis the list's, its host
  current there, at the copy's generation (the host's newest). So a host
  removed, or paired again (a new generation), since the read, or another
  account's copy, holds nothing.
- **At signing.** The grant's builder checks again, at the list and the
  clock it signs by (the owner may have taken a while): the custodian's
  standing (a demotion, or a freeze: `not_a_custodian`), the held copy's
  (step 3's check: a removal, or a new generation, while the owner was
  asked: `no_custody`), steps 6 and 7 (`time`, `copy_too_old`; and a copy
  that crossed W while asked would now need the stale-key confirmation the
  owner wasn't asked: `copy_too_old`), and the key against the held copy's
  `key_check` (`no_custody`). It signs only with the confirmations the
  verdict asks, given by the owner (`UnlockGrantRequest::finish` takes
  them), and carries the stale-key facts to its signer
  (`UnlockGrantRequest::stale_key`), so the second confirmation can show
  them. The owner's prompt runs between that build and the release, so the
  release runs every one of those checks again after the signature, at the
  list and clock as they are then (`finish(signature, confirmed, list,
  now)`; the one-call `sign_unlock_grant` reads them once the provider's
  prompt has returned): a host removed, a demotion or a freeze, the
  request's 300 s or a copy crossing W during the prompt, and nothing is
  released (`SignRefusal::Refused`, the `denied` code to answer with). The
  seal the signed statement names is made at the build, before the prompt
  (the signature covers its `sealed_hash`); it never leaves the request
  unless the release passes.

A host's storage key reaches custody only through a pairing's
first rotation ("The host's lifecycle"). A host with no device list
pinned has no custodians, so it accepts no grant.

**The grant back: `atem-unlock-grant-v2`.** The grant names its signer:

```
atem-unlock-grant-v2 = enc(label, account, signer, device_id, storage_kid,
                           SHA-256(request statement bytes), sealed_hash)
```

- `signer` is the custodian's device-list `device_id`. It signs with its
  `auth_key`: P-256 ECDSA over SHA-256 of the statement, 64-byte `r ‖ s`
  with low S, as `SignedWire`.
- The seal: HPKE to the request's `e_pub` with `info =
  enc("atem-unlock-info-v1", account, device_id, storage_kid, SHA-256(request
  statement bytes))`, empty AAD, the 32-byte storage key; `sealed_hash =
  SHA-256(enc(encapped_key, ciphertext))`.
- On the link, an unknown message is dropped unanswered, and an
  `unlockGrant` is judged as v2 only.

The host accepts a grant in this order:
1. `malformed`: not the v2 label, not seven fields, an id outside the id
   rule, a kid that isn't 8 lowercase hex characters, a hash that isn't 32
   bytes.
2. The signer's class at the host's committed head (a host with no list
   pinned accepts no grant):
   - absent, `signer_unknown` (the host's list may be behind; it catches
     up through a device that connects or its own fetch, "The host's
     head");
   - an Ed25519 manager, `signer_not_p256`;
   - removed, demoted or a service, `signer_not_custodian`.
3. `bad_signature`: not 64 bytes, a high S, or not verifying with the
   signer's `auth_key`.
4. `mismatch`: another `account` or `device_id` than its own, a request
   hash other than the request in flight's, a `storage_kid` other than the
   request's, a `sealed_hash` other than the seal's.
5. The open with `E` (used once), whose plaintext must be 32 bytes; then
   the sealed file that carries that kid.

In the shared core, `custody::unlock::grant` has `UnlockGrantV2` (its strict
reader is step 1), `GrantWire` (the `unlockGrant` shape), the custodian's
`UnlockGrantRequest` (built from a checked request and the key it holds,
sealed with a fresh ephemeral; its signature normalized to low S and checked
under its `auth_key`) and `sign_unlock_grant`, and the host's `check_grant`
(steps 1 to 4, by its committed list, `Judge::list`) with
`CheckedGrant::finish_open` for step 5 on what the cred agent's open gave.
**Atem's readings, for Astation's agreement:**
- Step 2: a signer the list holds but never as a member (a host, current
  or removed, or the recovery key) is `signer_not_custodian`, as the
  credentials reader's `signer_not_manager`; so is the subject of a
  `recovery_add` still pending or cancelled on the host (the list isn't
  behind).
- Step 1: `account` need only be UTF-8 (step 4 judges its value); the
  wire is exactly its fields, standard base64 with canonical padding, each
  at most 1 KiB, bounded before decoding. `device_id` and `signer` keep
  the id rule (step 1's "an id outside the id rule"): a host's `atem_id`
  is ASCII only (atem-identity.md).
- Step 4 also refuses a request in flight that doesn't read or names
  another account or device than the host's, and a list of another
  account: fail closed.
- After a custody alarm the host still accepts grants (the alarm stops new
  copies, not unlocks).

Step 5 (agreed with Astation): `E` is used once, by the open that succeeds. A
grant that passes 1 to 4 but doesn't open is `refused` to its custodian and
`E` is kept for the next. The custodian's release log records the release
whatever `unlock_result` says, and on `refused` the app tells the owner the
host couldn't open the key it sent.

The cred agent's requests for it (`src/memory/custody_grant.rs`;
`already_unlocked` once unlocked: the first grant won):
- **`custody_unlock_begin{session?, retry_kid?}`.** A request's single-use `E` and
  nonce for the newest sealed file's kid (`.next` first, then the current
  file, then a lone `.prev`; a current file that doesn't read fails closed),
  with the kids every file carries. It is for the whole host, or for
  `session` alone; a new unlock drops the `E`s of the last one for the same.
  With `retry_kid`, the unlock's one retry beside the first, for a
  kid a file carries that wasn't asked (`no_file`, `no_unlock` otherwise).
- **`custody_unlock_finish{request, grant}`.** The host's own request is read
  with the core's one strict reader (`UnlockRequest::parse`) and must be in
  flight (`no_unlock`). Steps 1 to 4 are the core's `check_grant` at the
  committed head whatever its state (`Judge::list`); a host with no list
  pinned accepts no grant (`list_unavailable`). The grant's `GrantWire` is
  built from the link message's own fields. Step 5 opens with that request's
  `E` and then the sealed file carrying the released kid. `E` is kept until a
  grant's key opens the file: a seal `E` doesn't open, a plaintext that isn't
  32 bytes, or a key that doesn't open the file is `open_failed`, and any
  refusal leaves the unlock in flight. Then every `E` of the unlock goes and
  the files move as the table under "Files across a crash" says. A grant for
  one session opens the keys for that session: the agent refuses a credential
  op of any other caller `cred_locked`. A later grant only widens that
  (another session, or everyone, which drops every `E`), and moves no file.
- **`session_ended{session}`** drops one session; the keys go with the last
  one served. **`cred_forget`** drops every credential key the agent opened
  (this host left a project); a read opens them again from the grants it
  brings.
- **The refusals** are coded: the grant's own by the core's codes
  (`malformed` … `open_failed`, which a carrier answers `refused`;
  `open_failed` is the HPKE open with `E`, a plaintext that isn't 32 bytes,
  or a key whose AEAD doesn't open the sealed file), the host's apart
  (`list_unavailable`, `not_verified`, `files_unreadable` for a sealed file
  whose version or fields don't read or whose authenticated content
  doesn't parse, `no_file`, `keys_not_pinned`: a resend is judged afresh).
  A sealed file that doesn't read is passed over when the grant's kid is
  sought, as the request's begin passes over a damaged `.next`.
- **`custody_unlock_end{requests}`**: an unlock that ended
  otherwise than with a grant (the owner's denial, expiry, the command
  gone) drops the `E`s of the requests it names at once; the runtime sends
  it as the run ends. Answers `done`, whatever it found.
- The verified signer goes back with the unlock (`signer`, its
  device-list id). The agent's `custodian_held` in its `status`
  means a custodian holds the key.

**The cred agent reads the list itself.** The cred agent holds the keys, so it
decides who receives them and whose grants count. Its caller, the runtime,
doesn't.
- It reads `pairing/membership.json` only, never `membership.carriage` or
  `membership.intent`.
- It verifies the list from the genesis pinned at the verification (the pin
  wrote it into `membership.json`), with the shared core's strict reader ("The
  list", below).
- When the list is frozen, held, faulted, or stopped at a deferred entry,
  the agent accepts grants by the last committed head. It writes no new
  copies until the list is reconciled.
- It picks every seal's recipients from its own reading. No agent request
  takes an `enc_key` from its caller.
- This adds the device list's parser (JSON, signatures, the chain's rules)
  to the process that holds the keys: a larger surface there. It is the
  shared core's reader, the one hosts and apps already run.

Its requests and state (`src/memory/custody.rs`; a locked agent refuses all but
`custody_status`, `cred_locked`):
- **The list.** `membership::committed_head`: `membership.json`, its
  freeze marker and fault record (never the carriage or the intent), at the
  last committed head whatever its state, with why it isn't reconciled
  (`frozen`, `held`). It is read with the host's own reader,
  `Membership::from_stored`, which checks the chain from the genesis
  `membership.json` carries (the pin wrote it there; `cred/state.json`
  keeps no genesis of its own) and keeps the runtime's recorded decisions
  (`verify_chain` would restart a pending recovery's wait at the
  agent's own clock), and its account must be the one this device was
  verified in (`cred/state.json`). A stop at a deferred entry lives only
  in the runtime, which doesn't begin a rotation then. Only for
  sealing, a carriage or an intent on disk (an unfinished write the
  runtime replays at its start, and may hold the list for meanwhile) counts
  as not reconciled too; it is never read.
- **`custody_begin{created_at, reason}`.** `created_at` is a reading of `D`
  the runtime passes in, since it is in each seal's `info`; the agent builds
  the bodies, the runtime only signs; one more than 30 days past the agent's
  own clock (a unit error) is `bad_request`. `reason` is recorded and decides
  nothing, so one the agent doesn't know is kept as given (1 to 64 bytes of
  `[a-z0-9_]`). Refused: an unreconciled list (`list_not_reconciled`), this
  host not current there (`host_not_current`), keys that aren't this device's
  pinned ones (`keys_not_pinned`, naming which of `device_pub`,
  `device_sign_pub` and `unlock_auth_pub` differ: no copy names an unlock-auth
  key no verified Astation pinned, nor `.next` a device key it didn't), no
  custodian (`no_custodian`: nothing written, no plain copy), a rotation
  running (`rotation_running`), an alarm in this generation (`custody_alarm`),
  keys opened from `.prev` (`via_prev`), a `.next` custody didn't write
  (`next_in_the_way`), a current file not under the key it holds
  (`files_changed`). Then, in this order: an unfinished custody rotation's
  `.next` (one whose key went with an earlier process, or one abandoned) is
  kept as `.prev`, since a custodian's newest copy may name its kid (the file
  table's "the unfinished `.next` becomes `.prev`"); the epoch (one past the
  larger of the write log's highest for this generation and the floor's, the
  highest kept through every pruning) and a kid never used here (not the
  current kid, nor any the custody state, its floor or a sealed file names)
  are drawn; one copy is sealed per custodian at the committed head
  (`custody::seal_rotation`); the floor, then the rotation and every copy's
  write-log entry (generation, epoch, kid, `sealed_hash`, custodian) are
  written; then `.next` (with the account keys); then the copies go back:
  `{device_id, body (no sig), enc, ct}`.
- **Who holds which file's key.** The state records, for the current file
  (`last_complete`) and for the `.prev` custody keeps (`kept_prev`), the
  rotation whose key it is under and every custodian that key was sealed for.
  An unlock may make a custody file current another way: a `.next` an earlier
  process left (the file table's "`.next` becomes current"), or a kept `.prev`
  (below); the next begin then takes that file's record as the current file's.
  That set decides what the copies name (the current kid as `prev_storage_kid`
  only when the current file is a recorded custody file: a previous custody
  rotation's; absent at a host's first sealing, a fresh pairing's) and which
  `.prev` goes (a custodian that may hold the current file's key is none at
  this begin's head: that rotation's completion deletes `.prev`). After a
  second abandoned rotation the custodians' key may sit in `.prev`:
  `kept_prev` names it, with its holders. Atem's reading for the unlock: an
  unlock that opens a custody-recorded `.prev` makes it current (the old
  current file becomes `.prev`) and the host rotates, never `via_prev`, since
  a custodian just released that key.
- **`custody_seal_for{device_id}`.** A custodian at the committed head
  now, on the running rotation's own list (its account and genesis, else
  `list_changed`), with the pinned keys: the copy it was sealed (the same
  bytes; the runtime's Ed25519 signature is the same too, so the Station
  answers `unchanged`), or, for one that joined, a copy of this rotation
  (its epoch, kid and `created_at`) at the head it was judged at, logged
  before it is handed out. One that left gets nothing, not even its
  earlier copy.
- **`custody_answer{device_id, epoch, storage_kid, outcome, stored?}`.** The
  core's `read_answer`, with the write log and the keys held (the current
  file's, and `.next`'s): `done` (recorded in memory), `next_epoch` (the epoch
  kept durably as the highest order, the rotation abandoned), `alarm`
  (recorded durably, the rotation abandoned; no copies in that generation
  until the host is paired again, `atem unpair` then `atem pair`) or `retry`.
  An answer that names another rotation than the running one is refused
  `not_this_rotation` and moves nothing: the agent's side of retiring an
  abandoned rotation's request ids. `complete` is said only once every
  custodian at the head, one at least, is done.
- **`custody_complete{excused}`.** Every custodian at the committed head
  done, or refused `not_a_custodian` and named in `excused` by the runtime
  (which fetched the list first); never with none done; refused on an
  unreconciled list; and only while `.next` reads and carries the
  rotation's key: a `.next` gone or unreadable abandons the rotation
  (`files_changed`), never a decision no file can carry out. The decision
  is written first (`completing`), then `device_keys.sealed` becomes
  `.prev` and `.next` becomes `device_keys.sealed`, `.prev` is deleted when
  the rotation followed a custodian's removal or demotion, a plain
  `device_keys` is deleted, and the state records the new current file's
  holders, the kept `.prev`'s, and prunes the log. A crash anywhere after
  the decision: the agent's next start rolls it forward, each step
  idempotent, before the plain-file migration (which waits while a
  completion is unfinished, so it never re-seals over the custodians'
  file); a decided completion no file carries the key of any more (its
  `.next` set aside by `atem unpair`, say) is abandoned with a log line,
  never retried for good. A step that fails in a running agent:
  `custody_complete` again finishes it. `follow_up` when a custodian it
  sealed for left: another rotation follows. The agent then holds the new
  key, `custodian_held` in its `status`.
- **`custody_status`** (read only, resent on a dropped connection): the list's
  state (`open`, `frozen`, `held`, `replay`, `not_pinned`, `failed`,
  `not_verified`), head, this host's generation and the custodians; the
  recorded rotation (live in this agent or abandoned; sealed, done, refused);
  the current and kept files with their holders; the highest order; an alarm;
  whether the custody state was lost; a plain file; and `pending`: no
  custodian holds the current key yet, or the plain `device_keys` remains, so
  a copy of the disk opens without any custodian. It is true from `atem pair`
  until its first rotation completes; the runtime shows it as "custody
  pending" in `atem status`. And `unlock_owed`: an unlock in this agent
  process since its last complete rotation, set at every unlock (a start
  unlocked from a plain file included), cleared at a completion and a lock;
  the runtime owes an `unlock` rotation exactly while it is set.
  `custody_begin{supersede: true}` (the runtime's driver, for a rotation that
  can't complete) abandons this generation's running rotation first, as a
  begin always abandons an older generation's; refused `prev_held` while that
  would delete an abandoned rotation's `.prev` a custodian at the head may
  hold (one not done in the running rotation), and `rotation_running` once its
  completion is decided.
- **The custody state** is `cred/state.json`'s `custody` object, read strictly
  within every field's bound (a damaged one stops custody, `custody_state`,
  and nothing else) and written under `state.lock`: the write log (at most
  1,024 entries: the running rotation's and the current file's, this
  generation's), the highest order, the running rotation, the current and kept
  files with who holds their keys, and an alarm (a later generation's first
  rotation drops it). **Its floor**, `cred/custody_floor`, written as
  `cred/trust_gen_floor` is (durable, only ever raised, before the state it
  guards), keeps the highest order, the latest rotation's kid and the highest
  generation's alarm. With the custody state lost, the floor keeps a rotation
  from starting below the host's own copies (the next put would read the
  Station's copy as never written: a false alarm), keeps that rotation's
  `.next` as custody's, keeps an alarm, and names the current file's rotation
  (so custody isn't reported pending when custodians hold the current key).
  The loss is reported (`custody_status`, the agent's log) until the next
  complete rotation, and no alarm is suppressed for it. The floor counts only
  in the host's current generation: one a reset left behind reports no loss
  and raises no epoch.
- **Atem's readings** (host-side, no wire change): a rotation whose key went
  with its process (a restart, a lock) is abandoned at the next begin, as one
  an answer abandons; a completion an earlier process decided is finished by a
  later request once the current file carries its key (what is left needs
  none), abandoned when no file carries it, else finished at the agent's next
  start; a `K` installed during a rotation is sealed into `.next` too.

**The host's head.** Before it seals a rotation, the host brings its committed
list to the head its Station last announced (`heads`, then `membership_fetch`,
as the revocation gate does). It fetches again on any `not_a_custodian` before
it seals again. A Station can still hide a removal by announcing an older
head, as account-trust.md §3.5 says; until another device carries the entry,
the host goes on sealing to the removed manager.

**Old disk images: the time bound.** W = 7 days. The owner accepts the
residual: within 7 days of a disk image, through a custodian the Station kept
stale, with the owner's approval. The bound answers this: a Station that
withholds the newest copy from one custodian, plus an old image of the host's
disk, plus the owner's approval, opens the old sealed file.
- **What opens.** The custodian still holds the older copy. The image's
  unlock-auth key signs a request for that kid, the custodian releases it,
  and the image's `device_keys.sealed` opens. That file holds the host's
  long-lived device keys, so every later `K` grant sealed to the host opens
  too.
- **Why the direct fixes fail.**
  - A proof under the host's current storage key doesn't help: a locked
    host doesn't hold that key, so it can prove nothing an image can't.
  - A signed epoch, a cross-check between custodians, and holding the
    Station to account all fail too. The image holds `host_channel_key`
    and `unlock_auth_key` in clear, so it can sign as the host. Only the
    Station connects the custodians.
- **The bound** has three parts:
  1. **The window.** A custodian refuses to release from a copy whose
     `created_at` is more than W before its own clock (`copy_too_old`).
     - Beyond W it releases only through a separate stale-key
       confirmation. That confirmation states the key's age in days and
       says: "if <host> was used after <date>, deny and reset it". The date
       is `created_at` + 24 hours: the keep-alive lets an honest host run up
       to a day past its newest copy, and an earlier date would flag that
       use. The age, the host and the date are normative; the wording is
       the app's. The vectors' `text` ("This storage key of host-a is 10
       days old. If host-a was used after 2026-10-30, deny and reset it.")
       is an example, not byte-normative.
     - It is a second, distinct confirmation after the grant's own, and
       is never remembered, batched or reused. Every grant needs a fresh
       confirmation anyway; only an automatic unlock inside W needs none.
     - An automatic unlock never releases beyond W.
     - The clocks close three gaps:
       - The host dates a copy on its delegated clock `D`, which never
         goes back.
       - A custodian refuses a copy dated more than 5 minutes ahead of its
         clock (`created_in_future`), so a host clock ahead, or a forged
         date, can't stretch the window.
       - A custodian's clock is the larger of its wall clock and a durable
         high-water mark, so setting it back doesn't reopen the window.
  2. **The keep-alive.** An unlocked host rotates at least every 24 hours,
     besides every unlock and every custodian change. So while it is in
     use, its newest copy is never older than a day. The cost is a small
     re-seal of `device_keys.sealed` and one put of about 1 KiB per
     custodian a day.
  3. **The release log.** Each custodian keeps, durably, a log per host of
     what it released: the copy's order, kid and `created_at`, and the time
     of the release.
     - Later it may read a copy of a higher order whose `created_at` is
       more than 10 minutes before a logged release of a lower one (the
       300 s request window plus the 5-minute allowance). That release
       served a key the Station had already replaced.
     - It then raises an alarm: "a copy of <host>'s disk from before
       <date> may be open: reset it and rotate K".
     - Inside the 10 minutes it raises none: two custodians may both
       release (the owner approves on the Mac and the phone, or the
       resolved hint is late), and the host rotates after the first grant,
       so the second release postdates the new copy; a clock skew under 5
       minutes does the same.

  In the shared core, `custody::unlock::window` has `W_MS`, `KEEP_ALIVE_MS`
  and `RELEASE_MARGIN_MS`; `StaleKey` (the age in whole days, the host,
  `created_at` + 24 hours; its `text` the vectors' example); the log's
  `Released` (its strict JSON form, for the app to keep) and `release_alarm`
  (the first logged release of a lower order more than 10 minutes after the
  newer copy was made; exactly 10 minutes raises none). The dates are UTC days
  (the alarm's date is the newer copy's `created_at`).
- **What remains** with the bound: an image of the host's disk no older
  than W, through a custodian the Station kept stale, with the owner's
  approval, opens. An older image opens only if the owner confirms the
  stale-key prompt against its warning.

**The host's lifecycle.**
- **When it writes.** The cred agent rotates while unlocked:
  - right after every unlock;
  - at once when its committed custodian set changes;
  - at least every 24 hours (the keep-alive);
  - at once when its own `add_host` changes.

  `atem pair`'s verification starts the host's first rotation: an
  operation's link never proves a route, so the runtime's driver writes
  it once the operation ended, and `atem pair` waits up to a minute for it
  ("From a pairing" below).
- **After an alarm**: let running work finish, then `atem unpair`, then `atem
  pair`. The new pairing's ceremony draws a new `host_channel_key`, so a
  forger holding the old one can't sign the new generation's copies and the
  alarm doesn't fire again; its first rotation seals the host's key to the
  custodians under the new generation. That pairing draws fresh device keys
  too, so the image's unlock-auth key signs nothing a new copy names. Until
  the host pairs again, the cred agent writes no copies in the alarmed
  generation (`custody_alarm`). It is the remedy wherever this design says to
  pair again: the write log's alarm, and a pairing cut short ("The
  signature").
- **A rotation.** One at a time. The agent draws and seals the key; the
  runtime signs with `host_channel_key`.
  1. It brings its list to the Station's head ("The host's head"), draws
     a storage kid never used on this device and the epoch
     ("Order"), and writes both durably to `cred/state.json`. Then it
     writes `device_keys.sealed.next` under the new key. The copies'
     `created_at`, which the runtime fills in as it builds the bodies, is
     a reading of the delegated clock `D`, which the runtime
     builds (src/runtime/host_clock/mod.rs) whenever custody
     runs.
  2. It builds one copy per custodian at the committed head, logs each,
     and puts each. A custodian that joins meanwhile gets this epoch too;
     one that leaves gets no more puts.
  3. The rotation is complete when every custodian at the committed head
     is done ("The host's reading of the answers"). A custodian refused
     `not_a_custodian` after a fresh fetch doesn't hold it back.
  4. Then `device_keys.sealed` becomes `.prev` and `.next` becomes
     `device_keys.sealed`.
  5. If a custodian left during it, another rotation follows.
- **Files across a crash.** Every custodian's newest copy names the kid of
  the current file or of an unfinished rotation's `.next`, and the host
  keeps both.
  - It keeps `.prev` until a grant for the current kid arrives. The one
    exception: after a rotation that followed a custodian's removal or
    demotion, `.prev` is under a key that manager may hold, so it is deleted
    once that rotation is complete.
  - A plain `device_keys` file is deleted when the host's first rotation
    completes.
  - The unlock request names the kid of the newest file. A
    `storage_kid_not_current` naming a kid the host has a file for is asked
    again once, with that kid; one naming any other kid is recorded and the
    unlock stays open, as after every automatic refusal. On the Astation link
    that refusal is unsigned, so a forged one costs one request at most.
  - The retry (`custody::unlock::UnlockRun::retry_kid` and `retry`) is a new
    unlock: a fresh `unlock_id`, `E`, request and hints to every custodian (a
    new request has a new hash, and the hints' sealed `request_hash` names the
    first). The first stays open; the first grant, or the owner's denial, on
    either ends both. One retry per unlock. Each request expires on its own,
    and the unlock ends `expired` when none is open. No field links the two; a
    custodian runs check 5 before any prompt and holds one kid per host, so on
    any one device only one of the two requests reaches a prompt; the host
    signs a resolved hint for both `unlock_id`s when either ends
    (`HostUnlock::close`).

  The file states, and what an unlock does:

  | Files | Asked first | Opened | Then |
  |---|---|---|---|
  | current | current | current | rotate |
  | current, `.prev` | current | current | delete `.prev` (a grant for the current kid), rotate |
  | current, `.prev` | current | `.prev` (the retry) | a `.prev` custody records becomes current and the current file `.prev` (one atomic exchange, below); rotate. Any other `.prev`: no rotation until an unlock opens the current file (`via_prev`) |
  | current, `.next` | `.next` | `.next` | `.next` becomes current, the current file `.prev`; rotate |
  | current, `.next` | `.next` | current (the retry) | the unfinished `.next` becomes `.prev`; rotate (its key isn't held: the rotation is never finished) |
  | current, `.next`, `.prev` | `.next` | `.next` or current | as the two rows above; the older `.prev` is dropped |
  | current, `.next`, `.prev` | `.next` | `.prev` (the retry) | as the third row, `.next` left where it is |
  | `.next`, `.prev` (a crash inside the promotion) | `.next` | `.next` | `.next` becomes current; rotate |
  | `.next`, `.prev` | `.next` | `.prev` (the retry) | `.prev` becomes current again, no `via_prev`; rotate once the next unlock has opened the current file, when `.next` is one custody didn't record (its begin refuses `next_in_the_way` until then) |
  | `.prev` alone | `.prev` | `.prev` | becomes current again, no `via_prev`; rotate |
  | none | — | — | the reset |

  In the table (Atem's readings, no wire change):
  - A `.prev` custody records (its kid in the custody state or its floor;
    records that don't read record nothing here) that the retry opens beside
    the current file becomes current, and the current file `.prev`, never
    `via_prev`: a custodian just released its key, and `via_prev` would block
    custody for good.
  - `via_prev` applies only to a `.prev` custody doesn't record that the
    retry opens beside the current file, which may hold keys it lacks.
    Opened with no current file, `.prev` is simply current again: the
    agent seals into it (so a `K` installs).
  - **The swap** is one atomic exchange of the two names where the
    filesystem can (Linux `renameat2` with `RENAME_EXCHANGE`, macOS
    `renamex_np` with `RENAME_SWAP`), then a directory sync. Elsewhere it
    takes three steps: the current file's exact bytes written to
    `device_keys.sealed.swap` and synced, `.prev` renamed over the current
    file, `.swap` renamed to `.prev`. A crash or a failure at any step loses
    no file: at the agent's start, and before each unlock request, a `.swap`
    with no `.prev` becomes `.prev` (the swap was past its second step); one
    beside a `.prev` is removed only when its bytes are the current file's
    (the copy the first step wrote), and any other is set aside as
    `device_keys.sealed.swap.kept-<ms>`, never deleted; the agent's start
    settles `.swap`'s stale temps the same way. A grant of the same unlock
    resent after the names moved (a failure past the second step, or the
    exchange's directory sync) finds its file current and keeps the
    replaced one as `.prev`: the unlock remembers the kid it swapped in.
    After the agent's restart that memory is gone, and the next unlock's
    grant for the current kid drops `.prev`, as any such grant does.
  - **What the swap costs.** The replaced current file may be older or newer
    than the opened one (newer when a restored Station kept the custodians'
    copies of an earlier rotation). It is kept as `.prev` until the rotation
    that follows completes, which seals `.next` from the opened file's account
    keys: a `K` only the replaced file carried is asked for again (the
    runtime's `key_needed` hint), and a retired `K` only it carried goes with
    it at that completion. Astation and the account's other devices still hold
    such a key; the host's pulls of fields under it wait until it is granted
    again or the migration that retired it completes.
- **Removal or demotion.** The Station deletes the manager's copy. The
  host refuses its grants at once and leaves it out of the next rotation,
  which an unlocked host starts at once. A locked host's file stays under a
  key the removed manager may have kept until a remaining custodian unlocks
  the host.
- **A kit-restored manager** becomes a custodian when its `recovery_add`
  takes effect, by each judge's own clock (§R9.5). An unlocked host then
  rotates at once and seals it a copy; a locked host does so after its
  next unlock, by another custodian. A put refused `not_a_custodian` by a
  Station whose clock hasn't reached the 24 hours is retried. The kit holds
  `K` only, never a storage key.
- **The bridge while locked.** A later manager handoff may carry, per host,
  the custody object the handing manager verified, verbatim, and the 32-byte
  key it opened (`{"custody": <object>, "storage_key": "<b64u>"}`, inside the
  handoff's sealed part).
  - The receiving manager checks the object as at a read, except that
    `custodian` names the handing manager, which must be a custodian at
    its head. As at a read's step 10, the object must be sealed to the
    handing manager's `enc_key` (`not_for_this_key`, after the handing
    manager's and the receiver's `not_a_custodian`: Atem's reading of "as
    at a read", for Astation's agreement; `custody::check_bridge`).
  - It checks the key against the object's `key_check` (`key_check_mismatch`
    otherwise), takes the object's order as its floor, and answers
    requests for that kid until a copy of its own replaces it. That floor
    names the handing manager's copy, so a copy of the receiver's own at the
    same order (host and receiver may disagree for a while on a
    kit-restored manager's standing) then reads `conflict`: harmless, the
    same kid and key, which it answers from the bridged key.
  - The host accepts its grant as any custodian's: by its standing at the
    host's head, not by who sealed to it.
  - The handoff's format is Astation's.
- **No custodian left.** A locked host whose committed list holds no
  custodian, or none holding its key, can't be unlocked: `atem cred unlock`
  says so and prints the steps in "Reset (start over)". An unlocked host
  with no custodian writes nothing and keeps no plain copy; `atem status`
  warns that the next restart needs the reset, and the host rotates at once
  when a custodian appears.
- **From a pairing.** A host's first rotation is its pairing's ("When it
  writes"): its generation's epoch 1, sealed to every custodian at its
  committed head, naming a `prev_storage_kid` only when the current file is a
  recorded custody file ("Who holds which file's key"). Until it completes,
  custody is pending (`custody_status.pending`, "custody pending" in `atem
  status`). A host paired during the account's recovery (account-trust.md
  §3.6) holds its own `add_host` behind the pending `recovery_add` until the
  recovery takes effect on its clock: its first rotation begins only then (the
  `Custody:` line says it waits for the recovery, and `atem pair` waits for no
  rotation).

**The rotation driver** (`src/runtime/custody/driver.rs`, `jobs.rs`,
`pass.rs`) runs in the bridge's Station step each pass and never waits there:
its cred agent requests (`custody_status`, `custody_begin`,
`custody_seal_for`, `custody_answer`, `custody_complete`) run one at a time on
a thread of their own, to the running agent only (never started for this). It
keeps nothing durable but one hint (`runtime/custody_station`, the Station
origin the last complete rotation's copies went to): the agent's state is the
truth, and after a runtime restart its first full look takes the agent's live
rotation up, if it is the committed generation's. A live rotation of another
generation (a re-pair while the agent stayed unlocked) is never taken up: the
next begin abandons it.
- **When it writes**, as above: custody pending with nothing complete in
  the committed generation (the first rotation, `pairing`, a re-pair's
  included); an unlock (the agent's own `custody_status.unlock_owed`, set
  at every unlock, cleared at a completion and a lock: a runtime start
  while unlocked owes nothing); the host's own `add_host` generation at
  the committed head; the committed custodian set other than the one the
  current key was sealed for; 24 hours of `D` after the last complete
  rotation's `created_at`; the link's Station origin other
  than the one the last complete rotation's copies went to (`station`); and
  again after a `next_epoch`, a follow-up, or a rotation the agent recorded
  and lost.
- **Before a begin**: the agent unlocked, serving custody, not opened from
  `.prev`, no alarm in this generation; the committed list reconciled (not
  frozen, held or faulted, no stop at a deferred entry) with a custodian,
  brought to the head the Station last announced on a link it associated with
  this host ("The host's head": so the first rotation of `atem pair` waits for
  the link's route proof); a reading of `D`, which is `created_at` (`D` more
  than 5 minutes ahead of the host clock's wall time is warned about, and
  rotates).
- **Each put and each retry** takes its bytes from `custody_seal_for` just
  before it (the agent's reading of the list gates it), signed with
  `host_channel_key`; the Station link's puts never put a copy again by
  themselves: one retired unanswered lapses to the driver. On a list that
  stops being reconciled, copies not sent yet are taken back.
- **Each answer** goes to the agent with its put's epoch and kid: `done`;
  `retry` (put again at the next of: a head move, a new association of the
  link (a new proof), 10 minutes); `next_epoch` and `alarm` abandon the
  rotation, its puts' request ids retired; a `not_a_custodian` is put again
  only after a fresh fetch, and refused again then, excused at the completion;
  `host_not_current` and `list_changed` drop the rotation (not this host's any
  more). The waits for a `heads` rely on the Station repeating them after the
  proof and every 30 s.
- **A rotation that can't complete** blocks no later one, the keep-alive
  included, until a lock: it is superseded (`custody_begin{supersede: true}`:
  the agent abandons it, its `.next` kept as `.prev`, and begins the next
  epoch) after 24 hours of `D` with no custodian newly done, or once the
  committed custodians differ from the ones it began for, after 10 minutes
  with no custodian newly done. Meanwhile `atem status` says what it waits
  for. The agent refuses a supersession that could delete the only file
  custodians hold (`prev_held`: the `.prev` it would drop is an abandoned
  rotation's, newer than the last complete one, and a custodian it was sealed
  for, still at the committed head, isn't done in the running rotation), and
  one of a rotation whose completion is decided (`rotation_running`); the
  driver asks again after 10 minutes, and the line says why it waits. A
  rotation taken up after a runtime restart with no custodian done keeps its
  24-hour clock from its own `created_at`.
- **The alarm**: a runtime.log line and `atem status`'s `Custody:` line,
  `alarm (<code>): …; no custody copy is written in this generation: let
  running work finish, then atem unpair, then atem pair`; no rotation begins
  in that generation (the agent refuses it too).
- **`atem status`**: `Custody:` from the running runtime while custody runs:
  `pending: no custodian holds this host's storage key yet, so a copy of this
  disk opens without one` from `atem pair` until its first rotation completes
  (the agent's `custody_status.pending`, or the plain `device_keys` file on
  disk, whether or not the agent runs or answers); `sealed for N custodians
  (epoch E, generation G)`; a rotation under way and what it waits for, or
  what a due one waits for; no custodian ("the next restart needs the reset");
  an agent of another build ("run atem cred lock, then atem cred unlock"); the
  alarm; and on a host the committed list no longer holds (a `remove_host` of
  it, Astation's "Deny and revoke": `this host was removed from the device
  list: custody stopped; pair again (atem unpair, then atem pair)`, with no
  rotation begun and no copy sent).
- **The idle exit**: a paired host's runtime never exits when idle
  (agent-runtime.md, "Lifetime"), so the first rotation after `atem pair`
  and a keep-alive aren't cut short.
- **Atem's readings** (Atem-only, no wire change): a rotation never begins
  without the Station link's association, so no `.next` is written while
  no put can go; refused begins and completions are tried again at a head
  move or after 10 minutes; a custodian the agent calls `not_a_custodian`
  at a head the runtime counts it a custodian at is sealed again after 10
  minutes; a lost Station-origin hint costs at most the keep-alive's day.

**A pairing's keys** (`atem pair`):
- **Fresh device keys.** Every verification (a first pairing's or an existing
  pairing's) draws fresh device keys: X25519, Ed25519 signing and unlock-auth
  (`Handshake::start(DeviceKeys::generate())`), whatever key files the device
  has and whatever the cred agent holds, which is asked nothing before the
  codes are confirmed. A cancelled ceremony, or one that fails before
  Astation's certificate is applied, touches neither the key files, nor their
  pins, nor the agent.
- **The switch, in an order no crash can undo:**
  1. Once the certificate and its device list check, and before the list is
     pinned: the agent drops the keys it holds, and every verification (all of
     them pin the keys about to be retired), the home and a revocation are
     forgotten, durably (`forget_old_keys_before_pin`,
     `TrustStore::forget_retired_keys`).
  2. The new generation's device list is pinned.
  3. The agent takes the new keys, unlocked; the old key files
     (`device_keys.sealed`, its `.next`, `.prev` and `.swap`,
     `unlock_auth_key`, a plain `device_keys`) are renamed to
     `<name>.retired-<stamp>` (Unix seconds); the new ones are written as
     a fresh device's, the plain `device_keys` included, kept until the
     first custody rotation completes; the new pins are saved
     and this Astation becomes the home.
  4. The retired plain `device_keys` is deleted, overwritten first; the
     retired sealed files stay aside (they can be deleted once the new pairing
     works). A retired plain file a crash left before this step is deleted,
     overwritten first, at the cred agent's next start or the next
     verification (its keys have no pin by then).

  The repo names remembered for the accounts the forgotten
  verifications named are kept: a re-pair of the same account keeps them
  (`TrustStore::retired_accounts`, kept until the new verification is
  saved).

  A `verifyCommit` Astation leaves unanswered is a failure: nothing is pinned
  and the pairing isn't done. A crash after step 1 leaves no pin of the old
  keys anywhere, so `custody_begin` finds the device unverified (nothing is
  sealed in the new generation) and an agent restarted from an old plain file
  finds no pin to take it under; `atem pair` verifies again with fresh keys. A
  failure in step 3 renames the old files back and leaves the agent as step 1
  left it (locked). `K` is asked for again (the runtime's `key_needed` hint).
- **Storage key ids.** The new sealed file's kid, and the one the agent draws
  when it re-seals a plain file at its start, avoid every kid custody's
  records name (`custody::recorded_kids`, read once; at most 64 draws), so an
  older generation's record never reads the new file as its own; the new
  sealed file's also avoids the kids of the sealed files on disk, retired ones
  included.
- **The wait.** The operation ends after the verification, its
  `done` naming the pinned generation; the runtime's link then reconnects
  and proves its route, and the driver rotates. The CLI asks the runtime's
  status every 500 ms for up to 60 s and says custody is complete once the
  driver reads the agent's custody no longer pending, its last complete
  rotation in that generation; otherwise it says custody is pending, what
  it waits for (the runtime's `Custody:` line) and that `atem status` shows
  when it completes, and exits 0: the pairing succeeded. (Debug builds:
  `ATEM_TEST_CUSTODY_WAIT_MS` shortens the wait for the binary tests.)
- **After an alarm.** `atem pair` says the agent's alarm of the earlier
  generation is cleared by the new one; the agent writes copies again in
  it (its alarm is per generation).

**What remains.**
- **Old disk images.** An image no older than W, a custodian the Station
  kept stale, and the owner's approval open it ("Old disk images: the time
  bound").
- **Denial.** An image of the current generation holds `host_channel_key`,
  so its holder can write copies the host never wrote, at any epoch. The
  host notices ("Alarm") and needs pairing again (`atem unpair`, then
  `atem pair`). Meanwhile it can deny custody. The Station can deny it
  anyway: it decides availability and can withhold or delete copies. A
  host whose custodians all lost their copies needs the reset.
- **A hidden removal.** A Station that hides a removal keeps the host
  sealing to the removed manager until another device carries the entry
  ("The host's head").
- **A removed custodian** that kept a key, with an image of the host's
  disk taken before the host's next rotation, opens it (#234).
- **The cred agent** parses the device list ("The cred agent reads the list
  itself").

**Test vectors** (custody).
`designs/protocol/fixtures/custody/custody-v1.json`, written by
`scripts/gen-custody-vectors.py` (Python's standard library and the
`cryptography` package; no code of this repository).
`python3 -I scripts/gen-custody-vectors.py --check <file>` compares the file
with what the script makes. Before it writes anything, the script reproduces
known answers others computed:
- the r9 test keys (`r9-vectors-keys.json`);
- log L's entry hashes and dev-mac's RFC 6979 signatures
  (`r9-vectors-membership-log.json`);
- a push hint's Ed25519 signature and its seal from `ikm_e`
  (`r9-vectors-push-hint.json`: the same object shape, host key and
  suite);
- the unlock request's signature and the fixed unlock seal of "Test
  vectors (step 2a)".

The shared core's tests: `crates/atem-client/tests/custody.rs`
reproduces the inputs' keys, the chain with its heads, custodians and
hosts, every object with its making written down (byte for byte, the
valid copies by the core's own builder), every read (in both of the
bindings' phases), every bridge, the Station's sequences (by the core's
reference store, `custody::ReferenceStore`: `put_check` and `keeps`),
which copies the Station keeps at each head, and the host's readings of
answers (each answer replayed through the core's Station but those no
honest Station gives). `crates/atem-client/tests/custody_unlock.rs`
reproduces the requests (read and written back byte for byte, their
signatures and hashes, and step 2a's known answers), every custodian check
of them, the release logs, the unlock runs, every grant (statements, RFC
6979 signatures with the `p256` crate, `info` and seals from `ikm_e`; the
two custodians' by the core's own builder) and every host check of them
through the open with `E`. The hints are `tests/unlock_carrier.rs`'s. The
frames' own vectors are `r9-vectors-station-calls.json`'s `custody`
(goldens, texts at the bound, refused texts, correlation), run by
atem-client's `tests/vectors.rs` and by `scripts/check-r9-vectors.py`'s
readers.

The device list is log L (E1–E6) and seven entries of the file's own, each
signed by dev-mac:

| Entry | Action | Custodians after it |
|---|---|---|
| E1–E6 | log L: dev-mac, host-a (generation 1), dev-phone and dev-ipad (managers), svc-discord, then dev-ipad removed | dev-mac, dev-phone |
| C7 | add dev-desk, an Ed25519 manager | dev-mac, dev-phone |
| C8 | `set_roles` dev-phone to control and view | dev-mac |
| C9 | `add_host` host-a at generation 2 (host-a paired again) | dev-mac |
| C10 | `remove_host` host-a | dev-mac |
| C11 | `set_roles` dev-phone to manage again | dev-mac, dev-phone |
| C12 | `add_host` host-b (dev-mac pairs a new host) | dev-mac, dev-phone |
| C13 | add dev-newmac, a manager promoted while host-b is locked | dev-mac, dev-newmac, dev-phone |

Inputs:
- account `acct-test-1`, hosts `host-a` and `host-b`;
- the r9 test keys by their labels (`host-a host_channel_key`, `host-a
  host_channel_key gen 2`, `host-b host_channel_key`, `dev-mac auth`,
  `dev-mac enc`, …);
- the unlock-auth key 32 × `33` (step 0–1's, `unlock_auth_pub`
  `17cb79fb…80ce`); after a reset, 32 × `34`; at generation 2 (paired
  again), 32 × `36`; host-b's, 32 × `35`;
- `E` 32 × `aa`;
- host-a's storage keys at generation 1: epoch 1 `4e5f6a7b` 32 × `ee`,
  epoch 2 `5c6d7e8f` 32 × `f2`, epoch 3 `6d7e8f90` 32 × `f3`; at
  generation 2, epoch 1 `7e8f90a1` 32 × `f4`; epoch 1's
  `prev_storage_kid` `0a1b2c3d`, an earlier sealed file's kid (a copy may
  name one at any epoch);
- W 604,800,000 ms (7 days);
- a seal's `ikm_e`: `SHA-256(enc(["atem-custody-test-ikm", name]))`.

Epoch 1's copy to dev-mac (`e1-dev-mac`, at head 6):

| Value | Result |
|---|---|
| `custodian.enc_kid` | `742c1f83d7133047` |
| `key_check` | `8723f1a114c5e136335c42d29d68dc84f0e1bffba990888db98dbe490c008553` |
| `info` | `000000146174656d2d637573746f64792d7365616c2d76310000000b616363742d746573742d310000002093501542f5f9f4a7ce3d08f79e267d4d80df3f8e35ae852f47216e3cc559cd8900000006686f73742d610000000800000000000000010000002017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce000000076465762d6d6163000000103734326331663833643731333330343700000008000000000000000100000008346535663661376200000008306131623263336400000008000001a186dd1c00` |
| `enc` | `f72ee94fa3cf75736061091a696f23273b741cb94bc13273605a40b34596131c` |
| `ct` | `a41d49300fa3d11eac488ce3f3fb5b5d94c2f2480ec371a9f3ba5ed23332a77eab1b947666142c4e71677b28938f10ba` |
| `sealed_hash` | `a916a05a066d80c9943ce2e44dbce3b6c0cc47a4c08a9d4fec54f35c66beb396` |
| signature (Ed25519, host-a) | `17df012e2ac2023043cd6f74896d46500644a22ff73192b37daecd4696fcd4cbc03904eb95d84f2ad0c9397f4d70681cf38f594d32bdd628a995d500409b3707` |

dev-mac's grant for host-a's request for epoch 2's kid:

| Value | Result |
|---|---|
| request hash | `126c92a89f31fc7891d8cf55724c8aed0a314afa5dbfa53b0e542e9067f9008d` |
| `atem-unlock-grant-v2` | `000000146174656d2d756e6c6f636b2d6772616e742d76320000000b616363742d746573742d31000000076465762d6d616300000006686f73742d6100000008356336643765386600000020126c92a89f31fc7891d8cf55724c8aed0a314afa5dbfa53b0e542e9067f9008d00000020036b281ff25104b0c1d0a431b5a0ad925e677a8dfb5b2eb8b0698e0900eee368` |
| signature (`r ‖ s`, RFC 6979, dev-mac) | `c564fe4c49a2a538c60467b49164358a30be61b88274dcbc1fa518a12dc77e1a65c58d0a338fd73298ef0a8174ab0ab97e6faac9242104e0eb22e2243e1633bb` |
| `encapped_key` | `4d7a37b83d025f09668ebe34a195c55b4eb8c139a6124a8cd1c1fb1a50d7de3a` |
| `ciphertext` | `265652e3c211d928fbed4e6e996c4f18493bc6a51e64c52f9a60ba0996d55f7846514374292555aa25950db22e212a3d` |

The `unlock_requested` hint to dev-mac for that request:

| Value | Result |
|---|---|
| `info` | `000000116174656d2d707573682d7365616c2d76310000000b616363742d746573742d310000002093501542f5f9f4a7ce3d08f79e267d4d80df3f8e35ae852f47216e3cc559cd8900000006686f73742d6100000008000000000000000100000010756e6c6f636b5f7265717565737465640000002433663261396334652d386231642d346536662d396137622d32633564386531663461366200000008000001a186df65f000000008000001a186e3f9d0000000076465762d6d61630000001037343263316638336437313333303437` |
| plaintext | `{"request_hash":"126c92a89f31fc7891d8cf55724c8aed0a314afa5dbfa53b0e542e9067f9008d"}` |
| signature (Ed25519, host-a) | `8ddd04fffee838242882cd1ba284a6354c7907c737f7417a6a7b288b886f73c2e864bcb9712134efa4b07e9978fbcb646a4abb6031fed2890d96931ba181bd06` |

The file also holds the following. Every outcome is derived by the script's
replay, reader and rules, not typed.
- **The chain**, with each head and each head's custodians and hosts.
- **49 objects**, each as on the wire with how it was made. 10 are valid
  copies:
  - host-a's epoch 1 to dev-mac and to dev-phone, epoch 2 to both, and
    epoch 3 after dev-phone's demotion;
  - generation 2's epoch 1 (host-a paired again, here with a new
    unlock-auth key), and a reset's;
  - host-b's first copies to dev-mac and dev-phone;
  - an epoch-1 copy dated exactly 5 minutes ahead of the reader's clock.

  Six more serve the host's reading of answers (another sealing of epoch
  2, a restored state's epoch 2, a forged and an honest epoch 4, a forgery
  of the current kid at epoch 2^53−1, and the host's own copy at
  2^53−1). The rest are refused.
- **50 reads** by a custodian at a head with a floor, on a clock of
  1793264500000. 10 are accepted, among them the honest epoch 4 over a
  floor at epoch 3 after a restored Station. The other 40 are refused,
  each with its code:
  - `host_trust_gen_not_current` twice: generation 1 read at head 9,
    against a floor below it and against one above it;
  - `stale` and `conflict`;
  - `not_for_this_device`, `not_a_custodian` (demoted, removed, an Ed25519
    manager) and `not_for_this_key`;
  - `host_not_current`;
  - `bad_signature`: another host's key, another generation's, an edit,
    the push hint's label;
  - `binding`, `list_behind` (twice, one for host-b paired at 12 and read
    at 11), `head_mismatch` and `bad_sealed`;
  - `created_in_future`: 5 minutes and 1 ms ahead;
  - `open_failed`: a non-empty AAD, a seal under another copy's `info`;
  - `key_check_mismatch`;
  - 17 `malformed`.
- **4 bridge checks**: accepted, a wrong key (`key_check_mismatch`), a copy
  sealed to another manager than the handing one, and a receiver that
  isn't a custodian yet.
- **8 Station sequences (38 puts)**, each step with the object the slot
  then holds. They cover:
  - `stored`, `unchanged`, `custody_conflict` and `custody_superseded`;
  - a generation-1 copy refused at head 9;
  - a restored Station holding epoch 1, which stores the host's epoch 4;
  - a new host's first puts;
  - each refusal;
  - a refusal carrying the slot's copy, and a put for another host
    carrying none while its slot holds one (Atem's reading).

  A copy whose seal is wrong is stored. The file also records which
  stored copies the Station keeps at heads 6 to 13.
- **13 readings of answers by the host**, each with its write log and the
  keys it holds:
  - `done` for `stored`, `unchanged`, another sealing of the same
    rotation, and the epoch 4 a restored Station stored;
  - `next_epoch` for a restored `cred/state.json`, whose copy's
    `key_check` matches the current file's key;
  - `alarm` for a copy the host never wrote, for a forgery of the current
    kid at epoch 2^53−1 with a garbage key, and for a next epoch past
    2^53−1;
  - `retry` for a 409 whose object doesn't verify;
  - `retry`, as Atem's readings for Astation's agreement, for answers no
    honest Station gives: this rotation's copy for another custodian, a
    refusal carrying a forged copy, the host's own copy below the put
    with the log pruned (else a false alarm), and an older generation's
    put answered with the newer generation's copy.
- **10 unlock requests and 11 custodian checks of them**:
  - `prompt` (one fresh confirmation), and `storage_kid_not_current` with
    the held kid and epoch;
  - `bad_request` twice, `time`, `no_custody` and `not_a_custodian`;
  - the window: `prompt` at exactly W, `copy_too_old` 1 s past it, the
    `stale_key_prompt` at 10 days (its days, host and date, `created_at` +
    24 hours, and two confirmations; its `text` is an example, not
    byte-normative); the automatic unlocks are
    `credentials/cred-requests-v1.json`'s;
  - a custodian clock set back below its high-water mark (`copy_too_old`).
- **5 release logs**: an alarm an hour past the newer copy; none for a
  release before it; none for a late second custodian 3 minutes after it;
  none at exactly 10 minutes; an alarm 1 ms past them.
- **4 unlock runs**: which answers end an unlock. A `no_custody` before a
  grant is recorded, and the grant ends it. A recorded refusal followed by
  `owner_denied` ends with the denial. Only automatic refusals leave it
  open. Expiry ends it.
- **3 `unlock_requested` hints**: one open hint per custodian at head 7,
  and the resolved hint.
- **15 grants and 16 host checks of them**:
  - accepted from dev-mac and dev-phone;
  - `signer_not_custodian` (demoted, removed, a service), `signer_not_p256`
    and `signer_unknown`;
  - `bad_signature` (forged, high S);
  - 5 `mismatch` and 2 `malformed`.

The seals are randomized in use; the vectors' ephemeral keys are
`DeriveKeyPair(ikm_e)` (RFC 9180 §7.1.3), so a Rust test reproduces them
with an RNG that yields `ikm_e`. Ed25519 signatures are deterministic. The
P-256 signatures are RFC 6979, which the `p256` crate reproduces byte for
byte; CryptoKit's are randomized, so Swift checks that they verify.

### Revoking a device

Revoking a host is a `remove_host` entry in the device list: the Station
deletes its custody copies and every custodian refuses it ("Unlock custody
(#234)"). A revoked or removed *manager* is a custodian no more: the host
refuses its grants at once and leaves it out of the next rotation.

```mermaid
flowchart LR
  A["Revoke laptop-2<br/>Touch ID"] --> B["Remove it from the device list:<br/>the Station deletes its<br/>custody copies"]
  B --> C["Rotate K, index key and<br/>every scope key it had"]
  C --> D["Re-encrypt + re-sign,<br/>bump manifest and directory counters"]
  D --> E["Seal new keys to the<br/>remaining verified devices"]
  E --> F["List every value in its scopes,<br/>fetched ones first, for rotation<br/>with the provider"]
```

1. Astation: Devices, Revoke, Touch ID.
2. A manager commits the device's removal. It can't unlock after its
   next reboot.
3. `K` is rotated (see "Rotation"). In one commit for the whole account, the
   index key is rotated, the device's own credential scope is deleted
   (in a commit before it when the list of names still names that scope:
   `credentials.md`, "Scopes and keys") and every other scope the device
   held gets a new scope key ("Credentials formats", "Versions and
   counters"): every value is encrypted and signed again, and every key is
   sealed to the remaining devices again.
4. Astation lists every credential value in the device's scopes, the ones
   the fetch log says it fetched first, so you can rotate them at the
   provider. The fetch log is kept by the relay and is best effort.

**Not implemented:** the signed `atem-revoked-v1` list and
dropping a revoked device's writes (build step 3). atem records a revocation only
from an `unlockDenied` with `revoked: true` (see "Wire messages (build step 2a)").

## K rotation v2 (#234)

**Agreed with Astation on #234** (7891606941, 7891927757). `K`'s authority is
the device list: any current manager signs, the order comes from the list's
newest `k_backup` (none means "no key yet"), and a host that lacks something
asks the managers through a sealed hint and takes what they sign over its own
r9 channel. The Station stores no `K` grant. A manager's removal of a device
rotates `K` automatically. What is marked **[R-n]** is Atem's reading where
the agreed design left it open ("Atem's readings and open questions").

The shared core has the statements, the host's judgement and its book of what
counts, a manager's builders and signer, the migration report, the `host.keys`
messages and the `key_needed` hint (`atem_client::account_key`,
`session::keys`, `push`; atem-client-ffi's `account_key.rs`), with vectors
`protocol/fixtures/keys/keys-v1.json` (written by
`scripts/gen-key-vectors.py`) and the `key_*` entries of
`r9-vectors-push-hint.json`. On the host, the cred agent judges at the
committed list and keeps the book (in `cred/state.json`, "Keys on disk
(atem)"), and the runtime has the `host.keys` dispatch, the `key_needed` hints
and the migration (`runtime/keys/`, `session_protocol/r9`).

### Signer and signature

- **Who signs** a v2 state or grant: a native member in effect holding
  `manage` whose `auth_key` is P-256, at the judge's head: the custodian
  rule (`custody::custodians`), the one `atem-unlock-grant-v2` and the
  credential statements use.
- **The signature**: P-256 ECDSA over SHA-256 of the statement's exact
  bytes (the statement is its own signing input, as `atem-unlock-grant-v2`
  and `atem-cred-manifest-v1`), 64-byte `r ‖ s`. A host refuses a high S;
  the builders normalize to low S. The verifying key is the signer's
  `auth_key` in the judge's device list, never a pinned Astation key.
- It is the same key as `verifyKeys.sign_pub` on the Mac, iPhone and
  Android.

### `atem-account-state-v2`

```text
atem-account-state-v2 = enc(label, account, signer, mode, kid)
```

| Field | Rule |
|---|---|
| `label` | `atem-account-state-v2` |
| `account` | UTF-8, 1+ bytes; must equal the list's `account_id` (else `mismatch`) |
| `signer` | the signer's device-list `device_id`, the id rule `[A-Za-z0-9._:-]{1,128}` |
| `mode` | `enabling` or `on` (ASCII). **[R-1]** `off` and `disabling` are `malformed`: under #130 a v2 state only starts or finishes a key's migration |
| `kid` | 8 lowercase hex |

Exactly 5 fields, at most 1 KiB, strict (`parse(bytes).encode() == bytes`).
The order of states comes from the list. `state_hash = SHA-256(statement
bytes)`. Wire: `{"statement": "<b64>", "signature": "<b64>"}`, standard base64
with canonical padding, each at most 1 KiB decoded, exactly these two keys.

### `atem-grant-v2`

```text
atem-grant-v2 = enc(label, account, signer, device_id, device_pub, kid, sealed_hash)
info          = enc("atem-grant-info-v2", account, device_id, device_pub, kid)
sealed_hash   = SHA-256(enc(encapped_key, ciphertext))
```

| Field | Rule |
|---|---|
| `device_id` | the host's `atem_device_id` (its device-list `host_id`), the id rule |
| `device_pub` | 32 raw bytes: the host's X25519 device key pinned at its verification |
| `kid` | 8 lowercase hex |
| `sealed_hash` | 32 raw bytes |

Exactly 7 fields, at most 1 KiB, strict **[R-2]**. (The index and scope keys'
grants are `atem-cred-grant-v1`.) The seal: RFC 9180 base mode, DHKEM(X25519,
HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, empty AAD, to `device_pub`, the
plaintext the 32-byte `K`. Wire (the `unlockGrant` shape): `{"grant":
{"statement", "signature"}, "encapped_key", "ciphertext"}`, each standard
base64, at most 1 KiB decoded, exactly these keys.

### The host's judgement of one item

Judged at the host's committed head (the last committed head on a frozen
or held list, as custody's). In this order; the first that fails decides.
Outcomes: `applied`, `duplicate`, `pending` (kept), `refused` (with a
code).

**A state:**
1. `malformed`: the parse.
2. The signer's class: absent from the list (not a member, not a host, not
   the recovery key) → **`pending`** `signer_unknown` (the list may be
   behind); an Ed25519 manager → `refused` `signer_not_p256`; removed,
   demoted, a service, a host, the recovery key, and **[R-3]** the subject
   of a `recovery_add` still pending or cancelled on this host → `refused`
   `signer_not_manager` (as the unlock grant's `signer_not_custodian`: the
   list isn't behind; the hint reaches that manager once its recovery takes
   effect).
3. `refused` `bad_signature` (a high S included).
4. `refused` `mismatch`: another account than the list's.
5. The kid: no `k_backup`, or not in the newest `k_backup`'s `kids` →
   **`pending`** `kid_not_listed`; listed but not `kids[0]` → `refused`
   `not_current_kid` **[R-4]** (it can never count again).
6. A state for this kid with this mode or a stronger one already applied →
   `duplicate` (whoever signed it); else `applied`. `on` supersedes
   `enabling` for one kid.

**A grant** (steps 1 to 3 as above, then):
4. `refused` `mismatch`: another account, a `device_id` other than the
   host's `atem_device_id`, a `device_pub` other than its pinned one, a
   `sealed_hash` other than the seal's.
5. The kid not in the newest `k_backup`'s `kids` → **`pending`**
   `kid_not_listed`.
6. The cred agent locked → **`pending`** `locked` **[R-5]** (applied at the
   next unlock).
7. `refused` `open_failed`: the seal doesn't open with the device key, or
   its plaintext isn't 32 bytes.
8. The kid's `K` already held: the same bytes → `duplicate`; other bytes →
   `refused` `key_conflict` **[R-6]** (one kid never names two keys;
   logged). Else installed (durable in the sealed file first) → `applied`.

The codes (`account_key::KeyCode`): pending `signer_unknown`,
`kid_not_listed`, `locked`; refused `malformed`, `signer_not_manager`,
`signer_not_p256`, `bad_signature`, `mismatch`, `not_current_kid`,
`open_failed`, `key_conflict`. A builder's or binding's own
`signing_failed` (the app's provider declined) never reaches the wire.

### Pending items

At most 8 per account, judged again when the list moves:

- kept with their exact bytes in the key book; identical bytes already
  pending are `pending` again, with no second copy;
- judged again at every move of the committed head, and the `locked` ones
  at every unlock; a final judgement (applied or refused) removes them, and
  never applies an item on an old judgement: a pending item whose signer
  was removed meanwhile is refused at the new head;
- a grant that passes its judgement stays pending until its install is
  durable or refused (`KeyBook::settle_grant`), so an install that fails
  loses nothing, and an identical pending copy goes with it;
- **[R-7]** a ninth drops the oldest (a runtime.log line): the hint loop is
  the reliability mechanism, so a dropped item costs a resend, never a
  stuck host;
- **[R-8]** each is kept at most 24 h on the host's wall clock (an item
  past it is no longer counted in `key_info.pending`, even before it is
  dropped).

A pending item's `key_put_result` carries why it waits as its `detail`
(one fixed service text per pending code, Atem's reading).

"What was applied stays applied": an applied state keeps counting for its
kid after its signer is removed or demoted, and an installed `K` stays.
The book keeps one applied state per kid and mode (at most 16), dropped
with its kid once the newest `k_backup` no longer lists it (Atem's
reading).

### What counts on the host

- **The current kid**: `kids[0]` of the newest `k_backup` at the committed
  head. None: **no key yet** (no state counts, sealed writes queue).
- **The counting state**: the applied state naming the current kid, `on`
  over `enabling`. A new `k_backup` stops the old kid's state counting.
- **Retired kids** **[R-9]**: when an `on` for kid X applies, every kid the
  newest `k_backup` lists after X then is retired, durably (in the key book)
  and for good: it never opens again, whatever kid is current later, even when
  a later `k_backup` still lists it. So a key a removed device holds stays
  refused through the next rotation. On the host the book isn't the only
  barrier ("Keys on disk (atem)"): the retired kids are also kept in
  `cred/retired_kids.json`, which only grows, and a retired kid's `K` is wiped
  from the sealed file; with no state counting, only the current kid opens.
- **Seal and keyed hash**: only under the current kid, only while its `K`
  is held, a state counts and the kid isn't retired
  (`KeyStatus::may_seal`). Otherwise sealed writes queue (as while the cred
  agent is locked), never plain text, never under an older kid. A current
  kid that is a retired one (a manager listed it first again) never counts
  and asks nothing.
- **Plain text from the relay** **[R-18]**: plain text is never accepted. A
  verified host never reads, applies or seals a row or field the relay serves
  in plain text, under the account's first key or in a rotation (encryption is
  the only mode, #130, and there is no plaintext migration). Such a row is
  dropped with one rate-limited log line: a pull skips it and its cursor
  passes it, a migration skips it (a plain vault entry is left out of the
  relay's rewrite, a plain summary, which the rewrite always sets, goes
  empty), and the read-back leaves it out. It never blocks a pull or holds a
  migration's report.
- **A row under a retired or unlisted kid**: a field the host would open (memory
  content, a skill file's path or content, a vault field) is dropped as
  plain text is, with a rate-limited log line, by a pull and by a
  migration and its read-back alike, when it is sealed
  - under a kid the committed list's newest `k_backup` doesn't name;
  - under a kid an applied `on` retired (the key book's retired kids, the
    agent's `KeyReport.retired_by_on`): after `on` it is no more
    trustworthy than plain text, since a removed device may hold that key,
    and it never opens again, so a relay replaying old ciphertext can
    stall no rotation.

  A row's repo hash is judged otherwise: a hash is named by a lookup in
  `repo_names.json`, which keeps every kid's hashes (never pruned at an `on`),
  so a host that recorded the name still names a hash under a retired kid, and
  keeps the row: a pull applies it, a migration moves it under the new kid
  (`replace_memory` makes such rows on purpose: a replaced unnamed fact keeps
  its old hash, its content under the newer kid). A row is dropped by its repo
  hash only when this host can't name it **and** its kid is one of those above
  (`EncryptionContext::drops_repo`), also when the hash is its only sealed
  value (a skill version with no files, as a deleted skill's): it can never
  learn the name, since names are learned only by hashing under a kid it holds
  and hasn't retired, so a migration can neither move it nor leave it (it isn't
  counted in `remaining`); a host that recorded the name moves it, and the pull
  brings it back under the new hash. A pull, a pass and its read-back judge it
  alike, each with the names it reads. The facts a host stored under such a
  hash go at its next sync (`Store::resolve_repos`), so it doesn't keep asking
  the directory for it. The content hash is computed again from the opened
  content, so its kid doesn't count.

  Every other listed kid that doesn't open stops the pull and fails a
  migration: one whose `K` the host lacks, and one the agent
  retires only failing closed (the floor not reading, or rebuilt after
  damage, or no state counting), so a pass never takes rows it can't read
  as migrated. The agent keeps no migration report while the floor
  doesn't read. A migration never blanks a sealed vault summary: one under
  a kid the list doesn't name leaves its vault out of the rewrite, and
  only a plain summary goes empty. A host whose list lagged behind a
  rotation drops the new kid's rows in a pull, so when its list names a
  kid it didn't before, its pull cursors start over and what it dropped is
  read again.
- **Open** **[R-9]**: under a listed kid whose `K` is held and that isn't
  retired: the current kid, or another listed kid until the counting state
  is `on` (after `on`, a field under an older kid is refused: a removed
  device holds that key and could forge rows under it;
  `KeyStatus::may_open`). Example: `k1` rotated to `k2`, `on k2` applied
  (`k1` retired), then `k3`: `k1` never opens again, `k2` opens until
  `on k3`.
- **Retention**: `K` is kept for every kid the newest `k_backup` lists
  that isn't retired (grants count for any listed kid); a key whose kid it
  no longer lists, or that an `on` retired, is wiped at the next
  reconcile. Keyed hashes under an older listed kid stay available until
  then (a host hashes its repo keys under it to name the rows still under
  that kid, `EncryptionContext::learn_names`; once wiped, `no retained key`). Managers drop a kid only after
  `on` for its successor: rows still under a dropped kid become unreadable
  on every host.

### The `host.keys` carrier

Feature `host.keys`, listed in every r9 welcome on a host with a pinned
list, hosting on or off (as `host.unlock`). Both ops ride the manager's
`atem-ch1` channel, which authenticates the host by its
`host_channel_key`. Only a custodian at the host's committed head may call
them, nobody on a frozen list. `key_get` answers `key_info`: what a grant
must name (`device_id` and `device_pub`: the list carries no
`device_pub`), and what counts on the host (its head, the current kid,
whether the cred agent is locked, the kids held, the kid lacking, the
counting state, the need, how many items are pending and the migration
report). `key_put{state?, grants[0..8]}` answers `key_put_result`, one
outcome per item, the state judged before the grants **[R-11]**. The wire,
the order of refusals and the readers are session-v1 R9.16; **[R-10]**
`key_info`'s fields beyond the agreed four, **[R-12]** no memo (a resend
after a lost result is judged again and gets `duplicate` for what
applied).

### The `key_needed` push hint

A hint kind beside `unlock_requested` (session-v1 R9.9): the same
`type`, label (`atem-push-hint-v1`), signer (`host_channel_key`), relay and
client rules. One open hint per custodian at the host's committed head,
the kid and the need sealed to its `enc_key` (`jcs({"kid", "need"})`), and
one resolved hint (`applied` or `ended`) when the need ends; a custodian
promoted while a need is open gets its own hint at the next pass.

- **The need** **[R-13]**: `grant` (the current kid's `K` isn't held),
  `state` (`K` held, no counting state), `on` (`enabling` counts
  and this host's migration report for it is ready). None while the cred
  agent is locked (the unlock comes first), on a frozen or held list, or
  before the first `k_backup`.
- **Episodes** **[R-14]**: each episode (a new `need_id`) is a 15-minute
  window, signed only while Atem's link carries relay messages. While the
  need lasts, a new episode starts as the previous window ends, back to
  back, so a manager coming online always finds a live hint. A window
  ending is not resolved; a need that ends (`applied`: what it asked for
  arrived; `ended`: the kid or need changed, the host was removed, the list
  froze) is resolved once.
- **Answering**: any custodian online opens a channel to the host,
  `key_get`, then `key_put`. A host offline during a rotation gets its grant after it
  comes back while a manager is online; its sealed writes queue meanwhile.
- **Silent**: the Mac answers at once in the background, a phone while
  Astation is in the foreground, with no notification and no provider push;
  the relay schedules no push for it (the reference `RelayLedger`), so it
  needs no collapse id.

### `deviceVerified`

```json
{"type":"deviceVerified","device_verified":{…},"account_state":{…}?,"grants":[<v2 grant wire>…],"membership":{"entries":[…]}}
```

- `account_state` is **optional** (an account with no `k_backup` has
  none) and is a v2 state; `grants` are v2 grants. Both are judged as
  `key_put`'s items against the list the certificate pins, pending kept.
- The certificate stays `atem-device-verified-v1`, verified with
  `verifyKeys.sign_pub` (covered by the safety code). **[R-15]** Its
  `sign_gen` and `epoch` are read and ignored, and the host also requires
  `sign_pub` to be a custodian's `auth_key` at the pinned head, tying the
  certificate to the list. For a list held behind a pending recovery it is
  judged at the recovery in effect (the preview the pin keeps), for Astation's
  confirmation. Defence in depth: the pairing's own check already requires
  this host's `add_host` signed by that key with `manage`, so a list that
  passes it can't fail this one.
- A host that lacks `K` after a verification asks through the hint.
- **[R-17]** An item the host refuses is a warning of the verification,
  never its failure (a pairing during the account's recovery may carry
  items signed by a manager who isn't one at the pinned head yet); one
  pending is kept.
- **[R-19]** `account_state` and `grants` ride the Astation link, which the
  relay reads and can rewrite: only the certificate and the list entries are
  bound to the ceremony, and a v2 state names no host and no time. So an
  `enabling` state from `deviceVerified` doesn't count: the host asks for a
  state (`need: state`) and takes it only over its channel (`key_put`), so a
  relay can't replay an old `enabling` into a new host's pairing to reopen an
  older kid or plain text ([R-18]). An `on` for the current kid is taken and
  may count (with `on` only the current kid opens). A fresh book from a
  pairing opens only the current kid until a channel-delivered state counts.
  The cost: one hint round trip for a host paired during a real migration. An
  item whose signer the pinned list doesn't hold is refused (a warning), never
  kept pending, and at most 8 grants are taken, so the link can't evict real
  pending items.

### The migration report

**[R-16]** After a successful migration pass ("Migrate and verify") under the
counting `enabling` state, the host keeps a report and serves it in
`key_info.migration`; once its report left nothing (`remaining` 0) it hints
`need: "on"`:

```json
"migration":{"kid":"7a3c9e10","state_hash":"<64 hex>","remaining":0,"key_proof":"<64 hex>"}
```

```text
proof_input = enc("atem-migration-complete-v2", account, device_id, kid, state_hash,
                  u64(MIGRATION_STORES), u64(remaining))
key_proof   = HMAC-SHA256(HKDF-SHA256(K_kid, salt = "", info = "atem-migration-proof-v1", 32), proof_input)
```

`state_hash` is SHA-256 of the applied `enabling` statement's bytes;
`MIGRATION_STORES` = 7, the stores the report covers as bits (memory 1, skills
with their history 2, vault with its history 4), fixed in every report
(`account_key::MIGRATION_STORES`); `remaining` the rows the pass left, an
integer from 0 to 2^53−1 (`account_key::MAX_REMAINING`). The channel
authenticates the host, so there is no device signature; the proof shows
possession of `K`. A custodian holding `K` checks it against the `enabling` it
expects (`account_key::verify_migration_report(K, account, device_id, kid,
state_hash, report)`: the kid and the statement's hash from `key_info.state`
and the statement the custodian signed or read; a report of another kid or
state is refused whatever its proof; the proof covers the report's own
`remaining`, which the custodian takes as given) and, once it holds and
`remaining` is 0, signs `on` for the kid. The book keeps a report only for the
counting `enabling` state (a pass under a replaced kid or state reports
nothing), a later one replacing it, and `on` for its kid answers it.

#### Rows under repos the host can't name

A `repo` row carries the repo's `h1.` keyed hash, and a host can hash it under
the new kid only if it can name the repo (`repo_names.json`). A host that never
used a repo can't, so a pass migrates what it can name and reports the rest:

- First it learns what it can: every repo key `repo_names.json` records for the
  account, and every name in the directory of repo names (below), hashed under
  each kid an unnamed row's hash names that the agent holds and hasn't retired
  (`EncryptionContext::learn_names`), and recorded. So a host that used a repo
  under another key names its rows under the older one, and one that never used
  it names it from the directory.
- A memory row, skill version or vault under a repo it still can't name stays
  as it is: never rewritten or dropped, and the pass doesn't fail. A row under a
  listed kid this host doesn't hold isn't left: it fails the pass, as any row
  under that kid does (its content can't be opened either), with the way to get
  the key, never counted as a repo this host never used
  (`EncryptionContext::leaves`). Nor is a row whose repo hash it can't name
  under a kid the list doesn't name or an applied `on` retired: it can never
  learn that name, so it is dropped unread, never counted (a host that recorded
  the name moves it; "A row under a retired or unlisted kid", above).
- The read-back counts the rows it finds so (not under the kid, under a
  repo it can't name; a vault, whatever it holds, is one row) and checks
  every other row; a row already under the kid whose repo it can't
  name is checked, not counted. The count is the report's `remaining`.
- `atem status`'s `Memory key:` line and the runtime's log say how many
  were left and why ("N rows under repos this host has never used; a
  host that used them, or the directory of repo names, finishes them"),
  and `key_info.migration.remaining` carries the count.
- A report with `remaining > 0` is served, but asks no `on` (`need` is
  `null`; `key_info`'s readers refuse `need: "on"` beside one): the
  Station refuses `on` with 409 `migration_incomplete` while a field under
  an older kid remains, so the hint would only make noise. A custodian
  that reads it takes `remaining` as given; another host that can name the
  rows finishes them.
- While rows are left the runtime runs a later pass only when it could
  make progress (`runtime::keys::Migration::due`): every 10 minutes
  (`MIGRATION_RETRY_MS`) the migrator reads the directory of repo names
  (publishing this host's names first) and runs the pass only if the names
  it names rows with changed since the last whole pass
  (`repo_names.json`'s names for the account as that pass named rows
  with them, so one recorded during it counts, and the directory's:
  `memory::migration::PassInputs`, digests; `Unchanged` otherwise, nothing
  rewritten); a whole pass at once when the committed head, the listed
  kids or the kids the agent holds moved (a newly held kid names rows under
  it; a state that moved or a new current kid serves no report, so a pass
  is due as for a first one); and a whole pass an hour after the last one
  anyway (`MIGRATION_BACKSTOP_MS`), since each reads the whole account. A
  pass skips what is already under the current kid, as always, and its
  report replaces the earlier one. These later passes run in the host's
  runtime, which never exits when idle while the host is paired.

#### The directory of repo names

The reserved vault whose summary is `atem.repos`
([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "The directory of
repo names"), so that names travel between hosts and any one host can finish a
rotation (`remaining` 0) once every repo's name is recorded
(`memory::repo_directory`, the one module that knows its storage).

- **The store:** a reserved vault per account in the global scope. Each entry
  is one repo key (`repo_names.json`'s keys), sealed as the
  shared core seals a directory entry. Only the names are hidden: the relay
  sees which vault every host reads, how many entries it holds and how long
  each is. The Station doesn't stop two hosts from making one at the same
  moment, and a data-account merge can bring two together: a reader takes the
  union of every such vault, and a writer appends to the oldest (the first the
  Station lists; it lists vaults by creation).
- **Its size:** a reader takes at most 4,096 names (`MAX_NAMES`; the rest
  are left, with a log line), and a writer adds at most 64 a call
  (`MAX_ADD`) and never past 4,096: at most 4 MiB of names.
- **Writing:** a host adds the names it records that the directory lacks,
  sealed in one `Crypt` batch and posted 8 at a time (`POSTS_IN_FLIGHT`),
  only while it can seal under the current kid (`enabling` or `on`, its `K`
  held, the agent unlocked: `EncryptionContext::can_seal`). It does so at every
  migration pass and every 10-minute check for one
  (`crypto::migrate_account_in`), and in a
  sync (`atem sync`, and the sync after a local change) only when its
  names differ from what its store marks as published
  (`sync::DirectorySync`: a digest of them per account and current kid,
  set once the directory holds them all, good for a day). Best effort: a
  failure is logged and the sync or pass goes on. Nothing is made from a
  read that listed no vaults (no state counted), so a state that arrives
  during a sync never makes a second directory. The Station can't dedupe
  entries (each seal has its own nonce): a duplicate a race leaves does no
  harm, since a reader dedupes and nothing fails on one.
- **Reading:** a migration pass, and its 10-minute checks, first load the
  directory (a read that fails is logged, and the pass names what the host
  knows); a sync reads it only when its pull met a repo hash it can't
  name, or when it has names to publish (above). Otherwise a sync makes
  no directory request. Each name is hashed under the kids the unnamed
  hashes name and the agent holds, and the mapping recorded in
  `repo_names.json`. An
  entry that doesn't open or isn't a repo key is skipped, with a log line; one
  the relay served in plain text, or under a kid the list doesn't name, is
  never read. One under a listed kid whose `K` this host lacks fails the read:
  skipped, its name would be added again.
- **Log lines** (a read that fails, a write that fails, damaged entries,
  names past the cap) go out at most once an hour per kind: through the
  store in a sync (each CLI command is a process of its own), in memory in
  the runtime. The summaries' plain-text and kid lines of a vault list
  keep their own once-a-minute limit, per process.
- **Migration:** it is a vault, so it migrates with the vault.
- **Agents** never get its contents ([vault.md](vault.md), "The directory of
  repo names (reserved)").
- **What it can't do:** rows under a repo that only a host removed before it
  published the name used keep `remaining > 0` on every host for good, and the
  account stays `enabling`: no host can name them, and there is no way out
  today short of removing those rows.

### Atem's readings and open questions

R-1 a v2 `mode` only `enabling`/`on`; R-2 the grant's fields and
`atem-grant-info-v2`; R-3 a pending or cancelled recovery's subject refused,
not pending; R-4 `not_current_kid`; R-5 grants pending while locked; R-6
`key_conflict`; R-7 the oldest pending item dropped at 9; R-8 pending items
kept 24 h; R-9 opens under an older listed kid only until `on`; R-10
`key_info`'s extra fields; R-11 the state before the grants; R-12 no memo;
R-13 the `state` and `on` needs; R-14 15-minute back-to-back episodes,
resolved only when the need ends; R-15 the certificate tied to a custodian's
`auth_key`; R-16 the migration report in `key_info`; R-17 a refused
`deviceVerified` item a warning; R-18 plain text never accepted; R-19 no
`enabling` from `deviceVerified`. Astation confirmed R-1 to R-16, R-18 and
R-19 (#234 7927553143).

On the host:
- the runtime migrates (not `atem cred unlock`): when the counting state
  is `enabling`, the agent holds its `K` and no report is kept, one pass
  at a time, again 10 minutes after a failure (`atem status` says it
  failed, why, and the way out: if it keeps failing, the host is paired
  again, `atem unpair`, then `atem pair`; managers never sign
  `on` without a host's report); a pass under a kid that moved
  reports nothing; a pass re-seals only what is under an older listed kid
  that isn't retired, skips plain text ([R-18]), and leaves a row, skill
  version or vault field already under the counting kid as it is (no
  rewrite, which would give it a fresh `seq` every host pulls again; the
  read-back still opens and checks it), so a pass tried again rewrites
  only what it hasn't moved yet;
- hints go and managers reach the host only while its runtime runs (a
  paired host's never exits when idle); a status the agent can't give (no
  agent, a damaged book, a failed read) is said with why on `Memory key:`;
  with no runtime `atem status` says the runtime migrates
  and asks the managers (`atem agent list` starts it), never that either
  is under way; at most 16 custodian calls wait for the agent, then `busy`;
- `atem status`'s `Memory key:` line says what counts (`<kid> (on)`,
  `<kid> (migrating to it)`, `waiting for a manager (this host lacks key
  <kid>; N managers asked)`, `waiting for a manager's signed state (key
  <kid>)`, `<kid> (migrated; waiting for a manager's on)`, `none yet`,
  `unknown (the cred agent isn't running)`, `, N items pending`).

In the shared core:
- a manager's builder signs nothing on a frozen list (`signer_not_manager`)
  and refuses before asking for a signature what a host would refuse at
  the signer's head;
- a client refuses a `key_info` naming another device than its welcome's
  `atem_device_id`, and one whose fields disagree (R9.16);
- `signing_failed` (the app's provider declined or failed) is the
  builders' and bindings' own code, never on the wire;
- `key_needed` is a hint kind of its own; its ack
  entries are an unlock's (8 keys open, 7 resolved); it is silent: no
  notification, no provider push and no collapse id.

Between the two sides (Astation, #234 7927553143): a manager's state and its
grant answering a hint are both routine, `SigningPurpose::KeyState` and
`KeyGrant` with no confirmation; and `key_put_result` doesn't carry the
updated `key_info` (Astation calls `key_get` again).

## Recovery kit

The Recovery Kit is **Astation's account recovery**, used only when every
Astation device is lost, in Astation's restore-account flow on a new
device. Its exact formats are in the r9 appendix of
[atem-session-v1.md](protocol/atem-session-v1.md), §R9.5, which wins
where this summary differs.

```
Recovery key: XXXX-XXXX-XXXX-…   (one 256-bit secret R, base32)
sign_seed    = HKDF-SHA256(R, info = "atem-recovery-sign-v1")   -> Ed25519 recovery key
kit X25519   = the same key in Montgomery form                  -> K backups are sealed to it
```

```mermaid
flowchart LR
  R["Recovery secret R<br/>in the kit only"] -->|"HKDF atem-recovery-sign-v1"| RSIGN["Recovery key<br/>Ed25519 (+ X25519 form)"]
  RSIGN -->|"public half in the device list"| HOSTS["every host"]
  RSIGN -->|"public half: any manager seals to it"| BLOB["atem-k-backup-v2 on the relay,<br/>versioned by k_backup log entries"]
  RSIGN -->|"signs recovery_add"| ADD["new device as manager,<br/>in effect 24 h after each host first sees it"]
  ADD -->|"approve (at once) or veto (cancel)<br/>by any manager"| HOSTS
```

- **Restore:** the new device opens the newest `atem-k-backup-v2`
  envelope (HPKE to the kit's public key, bound to account, genesis,
  `blob_version`, kids and kit; its version floor is the newest
  `k_backup` entry in the device list), stores `K`, then signs a
  `recovery_add` that makes it a manager of the existing device list.
- **24-hour wait:** each host applies it 24 hours after it first sees it,
  on its own clock (monotonic and wall, whichever ends later; never a
  timestamp in the entry). Meanwhile the new device has no access, every
  host lists the pending entry in its `welcome` and shows it locally, and
  any manager can approve it (in effect at once) or veto it (cancelled)
  by any route. Reads by existing devices are unaffected.
- **Replaceable kit:** a manager replaces the kit with
  `set_recovery_key`: co-signed by the current kit, at once; without it
  (kit lost), after the same 24-hour wait with approve and veto. A
  replaced key never signs again. Any manager re-seals the K backup to
  the new kit's public key (no `R` needed); after a lost kit Astation
  also rotates `K`. With no manager and no kit, each host is re-paired.

Rules:
1. `R` is a fresh random secret, **never `K`**. The kit backs up `K` only:
   never storage keys, and never credential scope or index keys (a
   manager-to-manager handoff of those keys comes later): `R` opens a backup
   at once, and the 24-hour wait guards a manager's place in the device list,
   not decryption, so a stolen kit would give every credential value.
2. Astation never keeps `R`; it needs only the kit's public key, which is
   in the device list.
3. The kit is shown behind Touch ID or the Mac password, and turning on
   memory encryption or credentials requires saving it first.
4. **Not implemented:** Any atem that still holds `K` can also re-grant it
   to a new Astation (`keyOffer`, approved on both sides).

If you lose every device and the kit, and no atem holds `K`, the data is
gone for good. That's the point of the design.

## Memory, skills and vault notes

### Injection into agents

**One mode.** What an atem writes into agents' files (the managed blocks in
`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `<repo>/CLAUDE.local.md`, and the
skill directories; `sync::apply_all`) comes only from rows it opened under a
key it holds, and from its own facts. Plain text is never applied:

| Device | Plain text from the relay | A row under a retired kid, or a kid the committed list doesn't name | Uploads | Injected |
|---|---|---|---|---|
| verified | dropped unread, never applied or sealed; one rate-limited runtime.log line; a pull's cursor and a migration pass it ([R-18]) | dropped the same way (a migration fails on any other listed kid it can't open; "What counts on the host") | sealed (queued while no state counts or the key is missing) | what it opened, and its own facts |
| not verified | not pulled: it syncs nothing ("This device isn't verified. Run `atem pair` first.") | not pulled | none | its own facts |

Vault content is not injected: it
reaches an agent only when the agent runs `atem vault read`, which drops
plain texts the same way. Until signed writes and the anti-rollback
check exist, the relay can still replay or retarget ciphertext under a key
the host holds (threat model).

### What gets encrypted

| Row | Sealed | In the clear |
|---|---|---|
| Fact | `content` | id, the scope fields, `content_hash` (a keyed hash), confidence, source, timestamps, validity, seq |
| Skill version | every file, and every file's path | the scope fields, name, version, `content_hash` (a keyed hash), source, timestamps |
| Vault | each entry's text, the summary | id, the scope fields, entry number, version, writer, timestamps |

- **Where it is defined.** The scope fields, a repo's hash, what each row's
  texts are sealed to and the two content hashes are
  [memory-and-vault-scopes.md](memory-and-vault-scopes.md), "The scope on a
  row". The shared core seals and opens every row (`atem_client::rows`,
  vectors `protocol/fixtures/rows/rows-v1.json`), and on the host only the cred
  agent calls it.
- **Format.** A sealed text is `e1.<kid>.<base64(nonce ‖ ciphertext)>`,
  XChaCha20-Poly1305 under `K` with a random 24-byte nonce and the associated
  data `"<record id>\n<field>"`, so the relay can't move a ciphertext to
  another record or field. A keyed hash is
  `h1.<kid>.<hex HMAC-SHA256(K, value)>`.
- **A skill version's files** are sealed for its scope's name, its name and its
  version, so a row stored under another version can't be opened by any device.
  The Station stores a push at exactly the version it was sealed for, or
  refuses it ([atem-memory.md](atem-memory.md), "Relay API"). A row that doesn't
  open all the same is held (its "Skill versions that don't open here"); a fact
  that doesn't open fails its page. A migration or read-back that meets such a
  row names it and the command that removes it (`atem skill rm <name> --purge
  --version <n>`). On the wire a sealed file is encoded once
  (`files_encoding: "e1-text"`), so a large one is about 1.33 times its size.
- **Not implemented:** binding the whole scope and a vault entry's number into
  the associated data (build step 3), so a ciphertext can't move to another
  repo or entry either.
- **Not implemented:** **Signed writes** (build step 3). **Planned**, to close
  the replay and swap residual. Every write, including an invalidation or
  replacement, carries an `atem-mem-write-v1` signature from the writer's
  device signing key over the record's plain metadata, its validity fields and
  the hash of each encrypted field. Readers check the signature, the writer's
  `atem-device-verified-v1` certificate and the revocation list, and drop
  anything that fails. So the relay can't change validity to bring back an
  invalidated fact, and a revoked device can't write.
- **No going back.** atem never replaces a record it holds with an older
  version or an earlier validity state. **Only partly built:** a local
  invalidation is kept when a pulled row lacks it, and a skill's lower version
  is skipped; a pulled memory row otherwise overwrites the local one
  (`sync::apply_pulled_memories`), a local deletion included, and vault reads
  keep no local state. The full rule is planned, see "Anti-rollback check on
  pulled rows".
- **Repo keys** would reveal repo names, so a row carries a keyed hash, and each
  host keeps the hash → name mapping locally. A pulled row whose repo this host
  can't name is kept, and never applied ([atem-memory.md](atem-memory.md),
  "Repos not known here yet"). A migration leaves the rows of a repo it can't
  name and counts them ("Rows under repos the host can't name").
- **`content_hash`** is what the relay dedupes on. A plain SHA-256 of a
  short fact can be guessed; a keyed HMAC can't.
- The local `knowledge.db` stays plain text (mode 0600), so search and
  managed blocks are unchanged. Encryption happens at the HTTP edges
  (`api.rs`, `vault_client.rs`).
- With no key yet, atem queues changes locally instead of sending plain
  text.

### Rotation

When a manager removes a device, Astation rotates `K` automatically. A manager
makes a new `K` with a new `kid`, commits a `k_backup` listing it first
(`kids[0]`), and signs `atem-account-state-v2` `enabling` for it. Each host
finds the new current kid at its committed head and hints the managers
(`key_needed`, `need: "grant"`); a manager online answers over the host's
channel with an `atem-grant-v2` (and the state). The host then seals only
under the new kid, re-encrypts what it holds and pushes it again, and once its
read-back passes it serves its migration report and, once the report left
nothing, hints `need: "on"`; a manager checks the report and signs `on`. Until
`on` a host still opens fields under an older listed kid; once `on` applies,
those kids are retired on that host for good, through every later rotation,
and their `K` is wiped there. A removed device can still read anything it
already downloaded, and can forge rows under an old kid it holds until `on`
for its successor applies on a host, never after. On the host the runtime runs
the pass: once the counting state is `enabling` and the agent holds its `K`,
it moves every protected field under the kid, reads them back and has the
agent keep the report (`runtime/keys`).

### Migrate and verify

An unlocked, verified Atem rewrites memories, skill versions, vault summaries
and all vault entry versions, then reads them back. Every nonempty protected
field must use the counting kid and every ciphertext authenticate under `K`,
but for the rows under repos this host can't name. What the relay served in
plain text or under a retired or unlisted kid is skipped, never sealed and
never read back ([R-18], "What counts on the host"). A failed, incomplete or
interrupted pass leaves no report. Writes and scans can be retried; a
successful rewrite acknowledgment alone is not a successful verification pass.
The rewrite opens and seals rows in groups of whole POSTs (the same 64-fact
and 16-skill batches; at most four cred-agent requests' worth of 1,024 ops and
2 MiB per step, and never more requests than one POST at a time; the first
group is the first POST alone), the next group while the POST before it is in
flight (vaults: the next vault while the previous one is POSTed). A POST also
stays within a byte budget, three quarters of the Station's cap on its route:
1.5 MiB of facts (`/api/memory/batch`, 2 MiB) and 12 MiB of skills
(`/api/skills/batch`, 16 MiB), so large rows go in more, smaller POSTs and one
larger than the budget goes alone; a POST of several rows the relay refuses as
too large (`413`: a Station with a smaller cap) goes again with half the
budget, and so does the rest of the pass; one row it refuses alone fails the
pass naming it (`memory row <id>`, `skill <name> version <n>`).

A vault is rewritten in calls of at most 768 KiB of JSON (`POST
/api/vault/{id}/encryption`; the Station takes 16 MiB), its entry versions in
history order and one larger than that alone; the vault is opened and sealed whole in
batches, not per call. A call (Astation's semantics, #120
7964147663) re-seals exactly the versions it lists, in one
transaction, and keeps every other version as it is; a version the relay
doesn't have refuses the whole call (`404`), changing nothing. Every call
carries the vault's sealed summary, which replaces the stored one (a call
without one keeps it), so a summary another device sets between two calls of a
vault is put back to the pass's snapshot (taken at the pass's start). The
calls go in order, so a pass that fails at
one leaves the calls before it re-sealed and sends nothing more of that vault;
the next pass leaves out what is already under the counting kid and goes on
from there. A call the relay refuses as too large (`413`) ends only its vault:
the other vaults go on and the pass fails at the end with the first such
refusal; any other refusal stops the pass. One that carries a single version
fails the pass naming the vault and the entry, on every pass, until the relay
takes it; a summary that alone is over a call's budget is named as the vault's
summary.

A POST of rows prepared by an earlier request (a vault's calls after its
first included) first confirms that the cred agent is still unlocked
under the counting kid (a `status`, not a `Crypt` request), so a lock or
a new kid stops the migration within one POST.

The read-back checks each page while the next one is fetched, and the first
failure ends the pass.

A manager that holds `K` checks the report ("The migration report") before it
signs `on`. The relay is transport and storage: nothing it says decides which
key counts. The report is a verified device's attestation about
the records it cryptographically checked, not proof that an untrusted
server erased all copies. The relay can withhold records or service; old
plaintext backups remain outside migration's confidentiality guarantee.

### Costs

- The relay's credential scan stops for encrypted fields. Only atem's
  local, fail-closed scan protects against uploading a credential.
- Server-side features that read content become impossible: server-side
  search, a web view, server-side ranking. None exist today.
- The relay operator can no longer debug content problems by looking at
  rows.
- Every device must be verified before it syncs memory.

### Anti-rollback check on pulled rows (planned)

**Planned, not implemented:** a check that a pulled row never lowers what
Atem already holds, built next to signed writes (build step 3).

Today the relay chooses what each pulled page holds, and Atem mostly accepts
it:

- **Memory rows.** `apply_pulled_memories` (`sync.rs`) passes each row to
  `Store::upsert_memory`, which overwrites the local row: content, scope
  and its id, `valid_at`, `deleted_at` and `seq`. Only `invalid_at` and
  the matching `superseded_by` are kept when the incoming row lacks them. So
  the relay can serve an older genuine version of a fact, or of its scope or
  repo hash, and a row without `deleted_at` brings back a fact deleted
  locally. `seq` is the relay's number.
- **Skills.** `apply_pulled_skills` skips a lower version and accepts an equal
  or higher one. The version is relay-supplied and unsigned, so an older
  genuine skill sent under a higher number replaces the newer one.
- **Vault.** Reads keep no local state, so nothing is compared.
- **Ciphertext.** The associated data binds a ciphertext to its record and
  field only (`atem_client::rows`), so an older ciphertext of the same record
  still opens.

Planned:

- Each record state carries a revision `rev` inside the signed write
  (`atem-mem-write-v1`, step 3), so the relay can neither forge nor lower it.
  A writer sets `rev` one above the highest it has seen for that record.
- Atem keeps, per record (a memory id, a skill's scope, its id and name, a
  vault entry), the highest `rev` it accepted and a hash of that state, in
  `knowledge.db` (vault gets a small table too, since it keeps no local copy).
- A pulled row is applied only if its `rev` is higher, or equal with the same
  state hash. A lower `rev`, or an equal one with a different state, is dropped
  and reported ("relay served an older version of <id>"); the pull goes on.
- Deletion and invalidation are final: a tombstone stays whatever later rows
  say. This part needs no signature and can ship before step 3. The `rev` part
  is only as strong as the signature that carries it; before step 3 it would
  only be advisory.
- Open: a deterministic tie-break when two devices write the same `rev`.
- Not covered: withholding. A device that never saw a newer write can be shown
  the older state, and a relay serving an old state of the whole account is
  withholding every newer write. Detecting that needs a signed head the
  devices compare, which is not planned here.

## Performance

The encrypted path is the path every sync, vault read and write, migration and
cold command takes, and it must be fast enough that nobody has a reason to
want plain text back. "Today" is the production path, with every row sealed
whole by the shared core, measured on 2026-12-25 on a shared host at a
1-minute load of 3 to 4 (Core i7-10700T); a number from another run says so.

**What is measured, and how.** `#[ignore]` performance tests in
`src/memory/perf_tests.rs` measure each item against temp profiles, a fake
relay (a local HTTP server with the relay's batch and pagination shape) and the
real `atem cred-agent` binary holding a test `K`; they touch no real profile and
no network. Run them with `cargo build --release`, then
`cargo test --release --bin atem perf_ -- --ignored --nocapture --test-threads=1`.
They print their numbers and assert no budget: whoever runs them compares the
numbers with the table below (a wall-time assertion would fail at random on a
shared CI host). They measure:

1. **Agent `Crypt` cost and round trips:** the cost of sealing and opening a
   row by its size, inside the agent and over the socket (the production path:
   one client and one connection per process, the build check on it, binary
   frames), and round trips per sync phase and per command.
2. **Sync:** the cred agent's time, and its share of the wall time, in a push,
   pull and apply of 10, 100, 1,000 and 5,000 facts (and of skills), with a
   file store as shipped and with an in-memory store; and against a relay that
   answers each request after a fixed 5 or 20 ms (`perf_2c`: 15 runs, each
   started only once the host's 1-minute load is under 1.5; medians). There is
   no plain sync to compare with, since rows are always sealed: the measure is
   the agent's time (its seals, opens and status checks as the client waits for
   them), and the client's own work per page (`perf_z`).
3. **Vault:** write and read-back latency by entry size (1 KiB, 64 KiB, 1 MiB).
4. **Migration:** records per second of a rotation to a new key: the rewrite
   plus the read-back.
5. **Cold command:** agent startup and first contact, the agent-side cost of
   unlock, and the agent's memory with and without `mlockall`, up to the
   largest row a client sends, and idle again afterwards; and (`perf_5b`) what a small request waits while
   another connection sends the largest seals back to back or stalls.
6. **Ciphertext overhead:** bytes per field, per row, per request, and on the
   agent socket.
7. **A skill file on the wire** (`perf_7`): one skill with a 1 KiB, 64 KiB
   or 1 MiB file pushed and pulled through the client: the HTTP bodies, the
   file's value and the times.

Loopback numbers: a real relay's round trip adds the same latency per HTTP
request with or without encryption, so the encryption share there is smaller,
which is why overlapping crypto with the network (F2) matters more than raw
speed. The host was a 2020 desktop CPU without SHA-NI, so the budgets are
conservative for Apple silicon. Measure on a quiet host: with every core of
that host busy (load 21, falling to 10) the same day, plain base64 and
`memset` took 2 to 2.6 times as long, and three budgets were missed (large
fields at 160 to 200 MiB/s, 4.2 to 4.7 µs per op, unlock in 11.1 ms). Not
measured: real relay latency and TLS, Touch ID and the network in unlock, a
truly cold boot, macOS, concurrent clients (beyond `perf_5b`'s one busy or
stalled connection), and signed writes (build step 3; they need a budget of
about 50 ms more per 1,000 facts once they land, with batched verification and
cached certificate checks).

**Budgets:**

| Area | Budget | Today | Status |
|---|---|---|---|
| Agent field ops | seal or open of a field of at most 1 KiB in at most 10 µs in the agent; at least 200 MiB/s for large fields | 2.2 to 4.5 µs; 370 to 440 MiB/s at 64 KiB and 1 MiB; a repo's hash 2.6 µs (`perf_1a`) | met |
| Agent round trips | **Pull and read-back:** at most 1 `Crypt` request per relay page, overlapped with the next GET. A row that doesn't open is answered in its place, so it costs no request more. **Push and migration:** at most 1 `Crypt` request per 1,024 ops / 2 MiB, plus one for the first chunk so its POST starts at once, and a small overhead above that, understood and bounded: exactly the planner's bound below the table, ⌈ops / 1,024⌉ + 1 + ⌈(G − 2)·(k − 1) / 1,024⌉ for a push and ⌈ops / 1,024⌉ + S·G − 1 in general. **Status checks:** one per connection (the build check), and one before each POST of ops sealed by an earlier `Crypt` request, so a lock stops the push or migration within one POST; they are not `Crypt` requests. One connection per process | `Crypt` requests per 1,000 / 5,000 facts: push 2 / 6, pull 5 / 25 (one per page), migration rewrite 6 / 14, read-back 9 / 29: a fact or a skill version is one op. A 1,000 / 5,000-fact push and pull is 28 / 133 socket round trips on one connection (`perf_2`): the build check, the `Crypt` requests, and a `KeyStatus` before each POST of ops sealed ahead (F2), which also says whether the kid still counts. A process keeps what building a context needs (`crypto::memo`: the agent's `KeyStatus`, kept while cred/state.json and the committed list's files keep their versions and at most 1 s), and a push group builds one context for its seals | met |
| One request | at most 100 µs p50 for a batch-1 request; at most 4 µs per 100 B op over the socket | 26 to 34 µs p50 (100 B seal, open or repo hash); 2.6 to 3.3 µs per op (`perf_1b`) | met |
| Large fields | at most 8 ms per MiB through the socket (seal or open) | 3.9 to 4.0 ms per MiB (`perf_1b`) | met |
| Sync | encryption adds at most 30 ms per 1,000 facts pushed, pulled and applied (at most 10 ms per 1,000 pulled) on loopback, and at most 5% of the wall time against the real relay | The agent's time (there is no sync without encryption to subtract). Loopback: a push, pull and apply 16 to 17 ms per 1,000 facts (82 to 84 ms at 5,000), a pull 4.6 to 5.7 ms per 1,000 (23 to 25 ms at 5,000) (`perf_2`, `perf_2b`). The client's own work beside it is 1.0 ms per 200-row page pulled (0.8 ms of it the content hashes) and 0.05 ms per 50 facts pushed (`perf_z`): about 10 ms per 1,000 pulled in all if nothing overlapped, and every page but the first is opened while the one before it is applied. Against a relay that answers after a fixed time (`perf_2c`, medians of 15, the agent's share of the wall time): after 20 ms 2.1% and 3.1% (push and pull, 1,000 and 5,000 facts), 2.2% and 2.3% (pull); after 5 ms 3.8%, 4.7%, 2.0% and 2.6%, single runs up to 5.6%. Those runs started at a load of 3 to 17, not under 1.5; 15 quiet ones (1,000 facts, push and pull, 5 ms) gave 3.9% | met by the agent's time, on loopback and against the relay with latency; the real relay is not measured |
| Directory of repo names (in a sync) | no budget set | `perf_2d` (release, Production agent, in-memory store, a sync pushing 10 facts; medians of 9 runs, 5 at 20 ms): with nothing to publish and no unnamed hash pulled, the store's mark spares the directory: the same 3 HTTP and 2 `Crypt` requests as without it, and the same time. A pull that met an unnamed hash reads it: +2 HTTP and +2 `Crypt` requests, +0.5 ms (11 names) and +2.8 ms (61) on loopback, +47 ms at 20 ms. A host's first publication: +14 HTTP requests for 11 names, +64 for 61 (the list, the vault made, its summary, one post per name, 8 in flight) and +2 `Crypt` requests (one seal batch, the summary), +1.4 / +6.5 ms on loopback, +244 ms for 61 names at 20 ms; once per host and name set (at most 64 a sync). A migration pass adds one directory read (and its first publication) per pass or 10-minute check | measured |
| Apply and injection | encryption adds 0 ms to apply; the planned injection gate at most 0.1 ms per apply | 0 ms. The gate's check is what counts: the agent's cached `KeyStatus` is 14 µs in process and 41 µs over the socket (42 µs in process within the racy window after a change, the list's files read and hashed and the verified list kept; 1.1 ms with nothing cached), while `verification::counting_mode`, which reads the files and verifies the committed list at each call, takes 1.0 ms (a 3-entry list) | met when the gate asks the agent; `counting_mode` (used today only for vault context) is over it |
| Vault | write plus read-back adds at most 0.5 ms for entries up to 4 KiB, at most 3 ms at 64 KiB, at most 15 ms per MiB | the agent's time in a write and its read-back (two `Crypt` requests): 0.13 ms at 1 KiB, 0.63 ms at 64 KiB, 8.1 ms at 1 MiB, of 0.5, 1.5 and 14.9 ms in all (`perf_3`) | met |
| Migration | a migration (every row under an older kid re-sealed into the current one) including the read-back at least 10,000 records/s; at most 1 `Crypt` request per 64-record rewrite batch (the statuses before POSTs of rows prepared by an earlier request are counted apart) | through the production socket (`perf_4`, a rotation): 14,373 records/s for 2,010 records (140 ms) and 18,380 for 6,010 (327 ms). `Crypt` requests for 1,000 / 5,000 facts and 10 skills: rewrite 6 / 14, vault 4, read-back 9 / 29, and 20 / 80 `KeyStatus` checks counted apart (the live checks before POSTs of rows prepared ahead; 39 / 127 agent calls in all). Against a 20 ms relay the socket adds 1.8% / 1.2% to a migration with the agent in process (no budget row) | met |
| Cold command | first agent contact at most 50 ms after spawn; agent startup at most 25 ms; unlock at most 10 ms on the agent side (Touch ID and the network excluded); `atem memory search` and the apply never touch the agent | first contact 5.4 ms (`perf_5`) and 11 ms (`perf_5c`; 6 to 11 ms in three runs of it alone); startup 2.8 ms and 8.7 ms (3.6 to 3.8 ms alone; `mlockall` adds under 1 ms); unlock 4.9 ms; 0 | met |
| Agent memory | at most 16 MiB of private memory (RssAnon) at rest unlocked without mlock, and at most 48 MiB peak; at most 48 MiB when `mlockall` applies, counted as the whole resident set (VmHWM and VmLck: with every page locked, the binary's own file-backed pages count there). File-backed code pages (RssFile: the binary's own pages, shared and reclaimable) aren't counted without mlock | No mlock (`perf_5`, KiB): RssAnon 1,848 unlocked with `K`, the same after a `custody_status`, 1,772 idle 3 s later; RssFile 16,408 to 16,532 beside it, not counted; peak (VmHWM) 29.9 MiB through `perf_5`'s requests, the largest field a client sends among them. With `mlockall` (the same run): VmRSS 16.8 MiB unlocked with `K` at rest, peak VmHWM 29.8 MiB, VmLck 46.4 MiB. Three more runs that day gave up to 18.2 MiB at rest and a peak of 31.3 MiB | met |
| Wire size | at most 52 B + 1.34x per field; skill files at most 1.4x raw on the wire | a field of n bytes is 12 + 4·⌈(n + 40) / 3⌉ B, 65 B + 1.33x: up to 16 B over the row's 52 B + 1.34x below about 2 KiB. Skill files (`perf_7`): a sealed file's value is 1.33x at 64 KiB and 1 MiB and 1.398x at 1 KiB; a 1 MiB push or pull body is 1.334x. A 1 KiB skill's push body is 1.83x, mostly the fixed part (sealed path, hashes, names, JSON) | skill files met; a field under about 2 KiB is over the letter of the row |

**The push and migration bound.** A small overhead above "1 per 1,024 ops plus
one for the first chunk" is accepted when it is understood and bounded. A push
of one kind, or a migration's rewrite of one kind, goes to the relay in
chunks: 50 memory ops, 8 skill ops, 64 memory or 16 skill rewrite rows. The
planner (`crypto::Planner`, the same for both) seals the first chunk alone, so
its POST starts as soon as that is answered, then groups of whole chunks, each
at most four requests' worth per step (4,096 `Crypt` ops and 8 MiB) and 4,096
queued ops; `run` splits each step of a group at 1,024 ops or 2 MiB. With
`ops` the `Crypt` ops of the push (one for each fact and for each skill
version, and one for the scope of a skill's delete or purge in a repo), G its
groups, S its dependent steps (a push 1; a rewrite 2: open, then seal) and k
the most `Crypt` ops one chunk carries (50 facts: 50), for ops of at most 2
KiB on the wire (so only the 1,024-op limit splits a request):

- requests ≤ ⌈ops / 1,024⌉ + S·G − 1. The extra requests are each group's
  partly filled last request per step: a group holds whole chunks.
- A push (one step, an op in every queued item): requests ≤
  ⌈ops / 1,024⌉ + 1 + ⌈(G − 2)·(k − 1) / 1,024⌉. A group ends only when the
  next chunk would pass 4,096 ops, so it leaves fewer than k slots unused,
  and every group but the first and the last holds more than 4,096 − k ops
  (G − 2 < ops / (4,097 − k)). Deletes and invalidations carry no op but
  count toward the 4,096 queued ops, so they can end a group early; that
  costs at most one partly filled request per such group (the first bound).
- At any size: never more requests than sealing each chunk alone.
- **Re-seals on a skill version conflict** (see "Skill versions" under "What
  gets encrypted"). A concurrent edit's skill is coalesced into one queued
  push and held back for the rest of the sync, so nothing is sealed again in
  that sync. Its ops sealed ahead are dropped unsent. The coalesced push is
  sealed at the next sync as an op queued then. With no conflict, nothing
  changes.

For facts this is "1 per 1,024 plus one", and then one request more now and
then as the unused slots add up: a group of 81 chunks (4,050 facts) leaves 46,
about one request more per 22 groups. 1,000 facts take 2 requests, 5,000 take
6, 30,000 take 31 (bound 32) and 100,000 take 100 against 99 (bound 101). At
most about (k − 1) / (4,097 − k) more, plus one: 1.2% at k = 50. Pinned by
`planned_requests_stay_within_the_documented_bound`
(both bounds, the group sizes, these examples) and
`planned_groups_never_take_more_requests_than_their_chunks_alone`.

**Where a sync's added time goes.** Against a relay with latency, a pull opens
each page while the page before it is applied; the apply (about 31 ms a page
in the file store) sets the pace, and the opens stay behind it. What remains
on the path is the first page's open, about 2 ms, which has nothing to
overlap. A push seals each group while one POST is in flight; at 5 ms a
group's seal (up to four requests) outlasts that POST, and at 20 ms the POST
covers it.

**Rule: a change that breaks a budget doesn't ship.** The `#[ignore]`
performance tests in `src/memory/perf_tests.rs` are the measurement. They run
before a release and on any change to the crypto path (`crypto.rs`, the cred
agent's `Crypt` and socket, the sync, vault and migration clients), and a result
over budget blocks the change (a person compares the printed numbers with the
table; the tests assert nothing). A budget moves only by an owner decision
that cites the measurement. A missed budget is fixed in the design (the fixes
below), never by a plain-text fallback.

**Fixes** the budgets rest on:

| # | Fix | Without it |
|---|---|---|
| F1 | Binary `Crypt` frames on the agent socket: a 10-byte header and length-prefixed raw fields (no base64 of the plain text, no JSON pass), agreed per connection in the build check's `status`; each buffer allocated once and wiped once over its allocation (`memset` and a compiler barrier) | A 1 MiB seal or open takes 15 to 16 ms, not 2.3 ms |
| F2 | Full-size, overlapped batches. Push and migration seal groups of whole relay chunks, up to four `Crypt` requests' worth per step: the first chunk alone, then each group while the POST before it is in flight; a chunk sends an op as sealed ahead only while it is unchanged under the same mode, key and data account, and a status goes before each POST of ops sealed by an earlier request (the lock bound). Pull and read-back open one `Crypt` request per page, the next page fetched and opened while the one before it is applied (one page ahead) | One `Crypt` request per relay chunk (about 20 per 1,000 facts pushed), each waited for on the path |
| F3 | One client and one connection per process: a process-wide agent client, the build check once per connection, a connection kept between requests; the agent keeps the parsed trust state while `cred/state.json` is unchanged | A one-op request takes 114 µs, not 26 µs |
| F4 | Remove redundant ops: deduplicate keyed hashes within a batch, build the HMAC once per request, cache `repo_names.json` per context | **Not approved, not implemented** (estimate: one third fewer push ops) |
| F5 | A lighter agent (see "One thread" under "Keys on disk"): one thread (a current-thread runtime `main` starts after the agent locked its memory); each page locked as it is first touched (`MCL_ONFAULT`); the heap kept between requests and given back once idle (glibc: blocks up to 32 MiB from the heap, no trim by itself, `malloc_trim` once 1 s passed with no request of 128 KiB or more and no connection ending) | With `mlockall`, 71 MiB at rest, not 13 to 17 MiB: the whole mapped executable and 16 worker stacks are read in and locked |
| F6 | The local store: one transaction per push batch's results and per pulled page (rows and cursor together), each chunk read from the queue after the last op sent | A 1,000-fact push and pull takes 5.6 s, not 0.3 s: an fsync per acked op and per pulled row |
| F7 | Faster cold autostart: poll a started agent after short pauses that grow to 100 ms (`START_POLLS_MS`), within 10 s | First contact takes 101 ms, not 5 to 16 ms |
| F8 | Skill files encoded once: a sealed file travels as its `e1.` text in a JSON string (`files_encoding: "e1-text"`; an empty file `""`) | A sealed file on the wire is 1.78 times its size, not 1.33 |

**A row of a repo this host can't name costs its page nothing.** It is kept
under its hash, never injected or installed, and the cursor moves on
("Repos not known here yet" in [atem-memory.md](atem-memory.md);
`perf_x_a_repo_this_host_never_named_stops_no_pull` checks it). In the
overlapped pull (F2) such a row is committed with its page and the page's
cursor, like any other row, and the resolve step runs once the pull's last
page has committed, outside any page's transaction.

## Credentials (`atem cred`)

The formats are the shared core's ("Credentials formats (build step 5)",
`atem_client::credentials`, with UniFFI and WASM exports). On the host, the
read path is `src/creds/` ("Reading", "Commands"), the cred agent's credential
ops are in `src/memory/cred_keys.rs`, the floor is in `cred/cred_floors.json`,
and the Station is called over HTTP ("The Station's credentials read API";
`creds::station::HttpStation`; debug builds can read a stand-in instead,
`ATEM_TEST_CRED_STATION`). The rules below are **agreed with Astation** (#236
7671136081), but for what they mark as Atem's reading. **Not implemented:**
`atem cred add` (build step 8).

Credentials store API keys and other secrets with a value that can differ
per scope: `openai` in DialF's repo and `openai` in convo-demo's are two
different values. They are their own feature: `atem vault` stays the
shared notepad for agents (see [[vault]]) and gets no credential commands.
Memory and skills only *name* a credential (see [[atem-memory]]).

### Projects and isolation

A repo is its normalized git `origin` URL, the same key Atem
Memory uses (`src/memory/repo.rs`): `git@github.com:Agora-Build/DialF.git`
and `https://github.com/agora-build/dialf` are both
`github.com/agora-build/dialf`. A project is one of the device list's
(`projects.md`). A repo with no remote, or one that no live project of this
host holds, has no repo scope and no project.

Isolation between scopes is cryptographic: a device can decrypt only the
scopes whose keys were sealed to it. The relay also refuses to serve rows
for scopes the device has no grant for, but nothing depends on that.

**The current directory is not a security boundary.** `atem cred get`
picks DialF's scopes because the current folder is in DialF's repo. On one
device, any process running as your user can read every scope that device was
granted. To keep two projects apart, give them separate devices: another
box, VM or OS user. Each OS user has its own device keys.

### Names and values

A credential is one name → value pair in a scope. Values are opaque text, 1 to
65,536 bytes of UTF-8 with no NUL, so PEM keys and JSON service-account files
fit. Names keep their spelling for display (`OPENAI_API_KEY`) and are matched
case-insensitively: `name_hmac` is computed over the ASCII-lowercased name,
and the original spelling is stored as a `c1.` value under the scope key, with
its hash in the signed row. Its associated data is the value's, under the
label `atem-cred-name-v1` ("Credentials formats (build step 5)"). Two names
that differ only in case can't exist.

### Writing (any current P-256 manager's app)

```mermaid
sequenceDiagram
  autonumber
  actor U as You
  participant S as Astation (Mac)
  participant R as Relay
  U->>S: Credentials, dialf, OPENAI_API_KEY, paste value
  S-->>U: Touch ID
  U->>S: approve
  S->>S: encrypt value + display name with scope key (dialf), version 4
  S->>S: sign row (Secure Enclave)
  S->>S: manifest counter 17 to 18, signed
  S->>S: directory counter up, pins manifest 18, signed
  S->>R: one commit: row + manifest + directory
  Note over R: never sees the value, the scope key, or the names
```

The scopes (global, a host, a project, a repo), what a row holds (a named
value, a connection, the list of names) and which commits need no
confirmation are `credentials.md`'s ("Scopes and keys", "The two kinds",
"The list of names"). The shared core builds a whole commit from the
verified state and the changes (`atem_client::credentials::commit`,
`build_commit`) and says which confirmation it asks.

1. In Astation: Credentials, pick a scope, Add / Update / Delete.
2. Touch ID (none for a routine commit, `credentials.md` "The two kinds").
3. Astation assigns the next `version` and encrypts the row's sealed value
   (`credentials.md` "The two kinds": strict JSON, `{"v":1,"kind":…}`) and
   the display name, the row's reference, with the scope key:
   XChaCha20-Poly1305, random 24-byte nonce, associated data
   `enc("atem-cred-v1", account, scope_hmac, kid, name_hmac, u64(version))`
   (the display name's under `atem-cred-name-v1`).
4. It signs `atem-cred-row-v1`, bumps the scope's manifest counter and signs
   the new `atem-cred-manifest-v1`, then signs a new
   `atem-scope-directory-v1` with its own counter bumped, pinning the new
   manifest by its counter, the SHA-256 of its statement and its kid.
   Every write re-signs the directory, since it pins each manifest.
5. It uploads them as one commit, in one request (Station's `PUT commit`: a
   compare-and-swap on the directory counter and the manifest counters;
   Station checks each row's `ct_hash` against its `c1.` text and each pin's
   hash against its manifest). Station takes a request of at most 16 MiB, and
   the core's builder refuses a commit that puts more than 15 MiB into it,
   before anything is signed (`credentials.md` "Scopes and keys" says what
   counts). Station accepts credential writes only from a current
   manager with a P-256 `auth_key` (Astation's Station API).

atem has no write path. A forged write from an atem would fail every other
atem's signature check anyway.

**What every writing manager keeps to:**
- **One statement per counter.** A manager never signs two different
  statements at one counter (a directory counter, or a scope's manifest
  counter) that a Station took or may have taken. A retry after a lost answer
  resends the same bytes it signed. A commit a Station refused outright, with
  the directory unmoved, is outside the rule: the manager reads the directory
  again, drops the refused bytes and builds the next commit at the same
  counters. Anything else takes the next counter.
- **Counters never restart.** A scope's manifest counter goes on from its
  highest, also after the scope is removed and made again under the same
  `scope_hmac`; the directory counter goes on for the account.
- **Its own durable floor.** Each manager keeps, durably, the newest
  directory and the newest manifest of each scope that it signed or
  verified, under the hosts' rules ("Reading", "Floors"). It never builds
  on, or re-signs, a Station state below that floor: a Station that offers
  less is refused, as a host refuses it.
- **A takeover.** A manager that writes while the Station already holds
  directories it didn't sign (it takes over from a lost one, or writes for the
  first time on an account another manager wrote) has no floor of the old
  manager's: until a manager-to-manager handoff exists, nothing carries it,
  nor the lost custodian's index and scope keys. It reads the newest directory
  and manifests it can verify on the Station, for their counters, and signs
  its first directory, and each scope's next manifest, at least 2^32 above the
  counters it read (the 2^62 cap keeps that within a `u64`). A manager that
  writes the account's first directory, with none on the Station, starts at 1
  and needs no margin. The Station may have withheld newer statements that
  hosts already accepted; the margin puts the new ones above them, so no host
  refuses them and no two different statements share a counter. Without the
  old keys it makes a new index key and new scope keys (new kids), and the
  owner enters the credentials again.
- **Only P-256 managers write.** An Ed25519 manager can't sign credential
  statements: the Station refuses its commits, the apps hide the
  credential editor on it, and a host refuses such a statement
  (`signer_not_p256`, exit 6).

**Before a manager seals a grant to a host** it must hold that host's device
key authenticated, not as the Station's `cred_devices` row says. With any
current manager as a signer the custodian may not be the manager that verified
the host:
- The Station carries, with the host's `atem-device-verified-v1`, the
  ceremony's `host_channel_pub`, `nonce_a` and `nonce_s`.
- The custodian finds the host's newest `add_host` in its committed device
  list, requires it to be current (no later `remove_host` of that host),
  and requires the certificate's `device_id` to be that entry's `host_id`
  and `host_channel_pub` to be its `host_key`.
- It recomputes the commitment `C = SHA-256(enc("atem-verify-commit-v1",
  device_pub, device_sign_pub, unlock_auth_pub, host_channel_pub,
  nonce_a))` from the certificate's keys and the transcript
  `SHA-256(enc("atem-verify-transcript-v1", C, nonce_a, nonce_s))`, and
  requires it to be the certificate's `transcript`.
- It verifies the certificate with the P-256 `auth_key` that the
  `add_host`'s signer had at that entry's `seq` (the verifying manager
  signs both; a later removal doesn't void a pairing).
- Only then does it seal to the certificate's `device_pub`.

Without the binding, `device_id` alone (the host's frozen `atem_id`) would
let an old certificate seal a grant to an old `device_pub` after the host
was reset and paired again. The Station carries certificates; it can't make
one.

A certificate the Station holds without `host_channel_pub`, `nonce_a` and
`nonce_s`: the manager that verified the host uploads them from its own record
of that ceremony (it computed the safety code from them). A host whose
verifying manager can't (it is gone, or kept no record) is paired again (`atem
unpair`, then `atem pair`), and the new ceremony's values are carried from
then on. Until one or the other, no custodian seals a grant to that host,
which reads exit 3.

### Reading (`atem cred get`)

```mermaid
sequenceDiagram
  autonumber
  participant C as atem cred get
  participant K as Cred agent
  participant R as Relay
  C->>C: require_pairing, device list pinned and serving, the caller's scopes
  C->>R: GET device (session auth)
  R-->>C: signed directory + this device's credential grants
  C->>C: verify the grants (a bad one is ignored), raise the floor
  C->>C: verify the directory against the floor
  C->>K: index grant: scope_hmac + name_hmac, each scope
  K-->>C: HMACs
  C->>C: decide the scope from the directory and this read's grants
  C->>R: POST read, manifests only (no fetch logged)
  R-->>C: signed manifests of scopes granted at their current kid
  C->>C: each manifest is its pin (counter, hash, kid); name listed?
  C->>R: POST read, one row (the list of names, then the credential's)
  R->>R: log the fetch
  R-->>C: signed row, c1. texts
  C->>C: row = its manifest entry
  C->>K: this read's scope grant + the c1. value
  K-->>C: what the row gives, by its kind
  C-->>C: print value to stdout
```

What a lookup looks for, in which scopes and with which exit code is
`credentials.md`'s ("Lookup"); this is how one read gets there.

1. `require_pairing`, a verified device (`cred/state.json`) and a pinned
   device list that serves (`pairing/membership.json`, read as committed:
   it says which managers may sign). A list that is held, frozen or faulted
   fails closed: exit 5, the list's state named. Then the caller's scopes, in
   order: the session's, as the runtime says them, or the current folder's
   ("The host's read path").
2. Fetch the directory and this device's credential grants (Station's `GET
   device`, session auth). **The grant set of this read is exactly the
   verified grants this response carried**; no local copy decides anything
   (Atem keeps none, "What each side stores"). Each grant is verified (its
   signer's class at the committed head, its signature, the account, this
   device's `device_id` and pinned `device_pub`); one that fails is ignored
   and the read goes on without it. Each accepted grant's `dir_counter`
   raises the floor ("Floors"). Then the directory: its signer, signature
   and account, and the floor rule: below the floor's counter, exit 6 with
   the floor named in the detail; at the floor's counter, accepted when the
   floor records no hash and refused unless its bytes are identical when it
   does; above, accepted. The floor then becomes the directory's counter
   and hash, written before anything from the directory is used.
3. The cred agent opens this read's index grant whose kid is the
   directory's `index_kid` (none: exit 3, "this device has no credentials
   grant yet") and computes each scope's `scope_hmac` and the name's
   `name_hmac` in each. A command first reads the list of names, the
   `atem.names` row of `global`, by steps 4 to 7: a reference it doesn't
   have is exit 2, with nothing more read. The launch mode doesn't need it.
4. Decide the scope from **signed** data, never from what the relay omits:
   the directory and this read's grants alone. A scope is granted when this
   read holds a scope grant for its `scope_hmac` at the kid the directory
   pins for it; an older kid's grant (a scope taken from this device gets
   a new scope key) counts as no grant.
   Each scope in order:
   - in the directory but not granted: exit 3. Never go on to the next
     scope, and never exit 1;
   - in the directory and granted: its manifest is required. Go on to the
     next scope only if that signed manifest doesn't list the name, or lists
     a row kept to other sessions (`credentials.md` "For one session"; step
     7 shows it);
   - not in the directory: go on to the next scope.
   With no scope left, exit 3: the list has it, and none of these scopes
   does.
5. Fetch the manifests the order needs, manifests only (Station's `POST
   read` naming scopes and no rows; the Station serves a manifest only for a
   scope this device is granted at its current kid, and logs no fetch for
   it). Each manifest: its signer, signature and account, its `scope_hmac`
   the scope asked for, and its counter, SHA-256 and kid exactly the
   directory's pin; otherwise exit 6. A granted scope whose manifest doesn't
   come: exit 1, never a fallback. A manifest whose counter is above the pin
   (a write landed between the two requests) makes the reader fetch `GET
   device` once more; still not the pin: exit 6.
6. Fetch the one row (`POST read` naming that scope and that `name_hmac`;
   the Station logs this fetch, of this value only: a later scope's value
   the read doesn't use is never fetched). The row: its signer's class, signature and
   account; its `scope_hmac` the manifest's; its `name_hmac`, `version` and
   `ct_hash` exactly the manifest entry; its `kid` the manifest's; both
   `c1.` texts name that kid; `ct_hash` and `name_ct_hash` the SHA-256 of
   the texts received. A validly signed older row is refused (exit 6). A
   listed name whose row doesn't come: exit 1, never a fallback.
7. The cred agent opens the scope grant (the op names the grant it uses)
   and decrypts the value with its associated data. The plaintext is the
   row's sealed value (`credentials.md` "The two kinds"), read strictly by
   the shared core's `open_value`; a row whose kind isn't its reference's is
   refused (exit 6). The agent answers by the kind: a named value's value, a
   connection's public fields (never that it has secret ones), or the list;
   with the row's `sessions`.
8. Print the value to stdout. Messages go to stderr.

`atem cred list` reads the list's row and, in a session, those rows of this
host's scope that the list doesn't name there, one of which may be kept to the
session; `atem cred default` and `atem cred request` read the list's row (a
request by an App ID, also the rows of the connections to Agora this host has
the key of, to tell which it is).

**Signers.** A statement's signer is judged at the host's committed
device-list head:
- absent from it: exit 1 (`signer_unknown`): the list may be behind. It
  catches up through any device that connects, and through the host's own
  `membership_fetch` (account-trust.md §3.4);
- removed, demoted (no `manage`), a service, or not P-256: exit 6
  (`signer_not_manager`, `signer_not_p256`). A removal or demotion acts once
  the committed head includes it;
- a grant whose signer fails either way is ignored, as any grant that
  doesn't verify.

**Floors.** A host keeps, per account, one floor: `(counter, hash or none)`,
starting at `(0, none)`, in `cred/cred_floors.json` (a file of its own beside
`cred/state.json`, under its lock, written atomically).
- A grant's `dir_counter` above the floor's counter raises the counter to
  it and clears the hash; one at or below it changes nothing.
- A directory below the floor's counter is refused. One at the floor's
  counter is accepted when no hash is recorded (its hash is then
  recorded), and only with identical bytes when one is. One above is
  accepted. An accepted directory's counter and hash become the floor.
- The floor only rises, and survives `atem unpair`, index-key rotations
  and scope-key rotations (no floor is kept per scope: the directory pins
  every manifest). Every grant is signed after the account's first
  directory is committed, so a `dir_counter` is at least 1, and a fresh
  device's first read is never older than the directory current when it
  was granted.
- A floor jam (the Station's newest directory below a host's floor, after a
  Station restore or a takeover from too low a counter) is cleared only by a
  manager signing a directory above the floor: the refusal's detail names the
  host's floor, and a manager that takes over signs above it with its margin
  ("Writing"). There is no local reset: a Station that serves a stale
  directory shows exactly that symptom, so a reset would let it roll the host
  back.
- Counters are capped: a directory counter, a manifest counter (in a manifest
  or a directory's pin) or a `dir_counter` above 2^62 is malformed; exactly
  2^62 is a valid counter. A takeover's 2^32 margin therefore always fits in a
  `u64`, and no honest takeover reaches the cap. A manager refuses to sign a
  counter more than 2^33 above the highest it can verify (a takeover uses
  exactly +2^32).
- What remains: a rogue or broken manager can still sign a valid counter at
  or near 2^62 and jam the hosts that accept it, since nothing above it
  can follow. With no local reset, recovering such a host means editing
  its floor in `cred/cred_floors.json` by hand (and removing that manager from
  the device list).
- What stays (withholding): the relay can withhold anything newer, but
  can't serve anything older than a host's floor. Going on to a later scope
  stays possible for a scope created after the newest grant or directory
  a host was served. Floors are per host, so two hosts can be shown
  different states without noticing.

A read needs three things: a valid pairing session (so the relay serves
the rows), the verified device key (the only key that opens the grant), and
the managers' keys in the pinned device list, with the floor (which reject
anything forged or stale). The relay controls only the first; the other two
never leave your devices.

**The host's read path** (`src/creds/`; Atem's readings where the
text above leaves a case open):
- **The Station's calls.** The read asks `GET device` (the directory, this
  device's grants and its newest lock statement), then one `POST read` for the
  manifests its order may need (each scope in the directory up to the first
  this read isn't granted: no fetch logged), then the list of names' row and
  the one row it returns, in the wire of "The Station's credentials read API"
  below, over HTTP (`creds::station::HttpStation`) on the selected Station:
  the origin the Station link uses (`station_route::destination`: a saved
  selection, else `astation_relay_url`; https, or http on a loopback address
  only, so the session never crosses a network in clear text), with the
  pairing's session and this device's verified `atem_device_id`. The read
  takes each answer as labelled with what it asked (a manifest by its scope, a
  row by its scope and name) and checks the statement's own fields against it,
  so a manifest of another scope served for this one is the core's `mismatch`
  (exit 6), not a missing manifest.
- **No directory on the Station** (an account that never had credentials):
  the list of names is empty, so a lookup is exit 2; the launch mode's
  refusal is `cred_no_grant`, `no_index_grant`; the grants' `dir_counter`s still
  raising the floor; but when a verified grant of the read (its
  `dir_counter` is at least 1) or this host's floor shows a directory
  existed, the Station is withholding it: exit 1.
- **A write between a read's requests** (the Station keeps only the current manifest
  and row, and each request reads its own snapshot): a manifest above its
  pin, a granted scope's manifest or a listed name's row that doesn't come
  (a delete, a kid rotation), and a row that isn't its manifest entry while validly signed (a write: a row above its entry; a
  scope-key rotation: the row re-encrypted under the new kid) each first
  make the read take `GET device` once more, at most once a read (in
  `get`, `list` and `resolve_anthropic` alike). That answer
  is one snapshot: its directory, checked against the floor and recorded,
  and its grants, verified and raising the floor, replace the read's (the
  core's `check_read` keeps the first response's grants for the directory
  fetched again: the host takes the newer snapshot whole, since grants
  come at current kids only); the manifests are asked again and every
  scope of the order is decided again under the new directory. When the
  new directory names another `index_kid` (an index-key rotation), its
  index grant at the new kid computes every `scope_hmac` and `name_hmac`
  again; none is exit 1 (a read again clears it). Only what still doesn't
  match after that fails: exit 6 (a row not its entry, a manifest not its
  pin), or exit 1 (what doesn't come). A manifest below its pin, of
  another hash or kid, or a statement that doesn't verify fails at once. A
  directory that doesn't come the second time is exit 1.
- **The cred agent judges every grant itself**, against the committed
  device list for its own device (the shared core opens a key only from a
  `VerifiedGrant`), besides the caller's check; a key it opened is kept by
  the statement's SHA-256 (at most 256) and still re-verified at each use.
- **The cred agent's ops** (`src/memory/cred_keys.rs`). Credential keys stay
  in their grants, sealed to the device key: nothing of them goes into
  `device_keys.sealed`. Each op names the grant it uses, one this read
  verified. The agent keeps an opened key in memory only, until it locks or
  exits; a grant it hasn't seen is opened afresh, never matched by kid or
  scope alone. No reply carries a key:
  - `cred_hmacs` (an index grant, the scopes and names): each `scope_hmac`
    and `name_hmac`;
  - `cred_open` (a scope grant, a row and its value's `c1.` text): by the
    row's kind, the value (read by the client into a wiped buffer), a
    connection's public fields, or the list of names; with the row's
    `sessions`;
  - `cred_token` (the same, of an Agora connection, and the token's kind and
    fields): the token, signed in the agent with the connection's
    certificate, and its App ID;
  - `cred_key` (the same): what a settings file's reference stands for, for
    Atem's own code: a named value's value, an Agora connection's App ID or
    another connection's `api_key`.

  A refusal carries a `code` beside its text, which the reader maps to its
  exit code: `cred_locked`, `list_unavailable`, `no_secret` (a connection
  without the certificate or key asked for) or the shared core's refusal
  class.
- **`resolve_anthropic` reads every row its scope holds** of the names it
  looks for (each a fetch logged), then decides: only its row says whether a
  credential is kept to other sessions. `both_kinds` and `base_url_only`
  come first, then the key's form (`key_invalid`) and the base URL's
  (`base_url_invalid`).
- **Where a lookup is from** (`creds::place`). Once it knows this host is
  paired, a command asks the runtime (`caller`, a request of its local
  protocol; one that is restarting is waited for, one that isn't running is
  started) for the session it is in, by its verified process ancestry: the
  answer is that session's id, repo and project (or why those two can't be
  told yet), or that it is in none. A runtime that can't be asked is exit 1:
  no answer never means no session. In a session, those are the scopes, and
  `--repo`, `--project` and `--global` are refused (exit 1). Outside one,
  the repo is the current folder's
  (`atem_client::repo::repo_key_of_remote`'s canonical key) or `--repo`'s,
  and the project is judged from it by the sessions' own rule
  (`projects.md`) on the device list and the repos documents the runtime
  keeps, or is `--project`'s, which this host must be in (else exit 3).
- **A place that can't be told.** By the one rule for a session's project
  (`Projects::untold`): a live project of this host names a repos document
  this host doesn't hold yet, and no project is known to hold the repo, or
  that one is what the session's launch named. A lookup there is refused
  (exit 1, the launch mode's `cred_unavailable`): a scope is never guessed or
  passed over. A locked host may not be able to read the document, so `atem
  cred get` at a terminal asks for the unlock first. `atem cred list` still
  shows the list, with a line on stderr, and in a session `atem cred
  default` still sets and clears that session's own default.
- **The list of names** is kept as last read, in the clear, in
  `cred/cred_names.json` with its directory's counter: a read of the same or
  an older directory never replaces it. `atem cred list`, `atem cred
  default` and `atem cred request` use it, with a line on stderr, while the
  keys are locked or a read is exit 1. The defaults set on this host are in
  `cred/cred_defaults.json`; one for a session goes once a write finds that
  session gone. `atem unpair` removes both files.
- **`atem cred list`** shows a credential as usable here when a scope the
  list names for it is among the caller's, and that scope is granted and
  comes before any that isn't (`no key yet` otherwise), and when its row on
  this host is kept to the caller's session. What the owner denied the
  session isn't usable in it.
- **The value** goes to stdout exactly, a newline after it only when
  stdout is a terminal (so `> file` and a pipe get its very bytes); every
  message to stderr. A usage error that clap itself catches exits 2, as
  clap does, told apart from "not in the list" by its stderr ("Commands").
- **The Station's words** (a refusal's code and detail, a parser's words
  about an answer) reach stderr only plain: control, format and line or
  paragraph separator characters dropped, each Station text cut at 256
  bytes.
- **The Station before the unlock:** `get` takes `GET device`
  before it asks the cred agent anything; a Station that doesn't answer
  it with a 200 in the wire is exit 1 at once, and no unlock is asked for
  a read that can't succeed. The read's own first `GET device` is that
  answer (no second request).
- **The agent's build:** `atem cred get|list|default` never start a cred agent;
  they check a running one against this build per connection as every
  command that may start one does (a locked agent of another build is
  asked to stop, then counts as not running: exit 4; an unlocked one is
  exit 1 with `OLDER_BUILD`).

### The Station's credentials read API (agreed with Astation, #236 7727695169)

The host's two endpoints of the Station's `/api/cred/v1` (`GET device` and
`POST read`). The wire is `src/creds/station.rs`'s `wire`; `HttpStation` calls
it over HTTP. The debug builds' stand-in (`creds::station::FileStation`,
`ATEM_TEST_CRED_STATION`) serves every request in exactly these bodies and
reads every answer with the reader `HttpStation` uses, so it is the reference:
the examples below are checked by its tests.

**Paths and auth.** On the host's relay base: `GET
/api/cred/v1/device?id=<atem_device_id>` and `POST
/api/cred/v1/read?id=<atem_device_id>`, each with `Authorization: session
<session_id>` (the pairing's session, as `/api/vault` and `/api/memory`).
`?id=` is the host's `atem_device_id` (its device-list `host_id`, the
grants' `device_id`), percent-encoded (`wire::url`). A missing `?id=` is 400.
- **The session's host.** The Station binds a session to its host through the
  managers: Mac, iPhone and Android add `host` (the `atem_device_id`) and
  `genesis` to `relayBind` and `relaySessions`, and bind existing sessions
  again on their next connection; the Station then requires that host to be
  current in that genesis (a current `add_host` at the Station's device-list
  head), whose account must be the session's data account. It compares `?id=`,
  after percent-decoding it, byte for byte with the bound host: a mismatch is
  403 `forbidden`, and so is a session not yet bound again (detail "this
  session names no host yet"), a host that isn't current, a service (`svc-`)
  or a manager (managers use their own routes). It serves only that host's
  grants and attributes every value fetch in its log to it.
- **No proof from the host.** The binding is the managers' claim. Nothing
  depends on that gate but the fetch log's attribution.

A body names no device or account. JSON bodies, UTF-8, each with `"v": 1`;
a request's `Content-Type` is `application/json` (parameters such as
`charset=utf-8` allowed), anything else 400 `invalid_request`.

**Encodings.** A statement is the core's `Signed` as `SignedWire`
(`{"statement", "signature"}`: base64 of its exact bytes and of `r ‖ s`); a
grant the core's `Signed` and `SealedGrant` as `GrantWire` (`{"signed",
"encapped_key", "ciphertext"}`); every base64 RFC 4648 standard with padding,
as "On the wire" (not base64url); an hmac as 64 lowercase hex characters; a
`c1.` text as itself. The Station passes every statement through byte for byte
(the host hashes and verifies what it receives).

**`GET device`.** 200 with the account's newest directory the Station holds
and this device's credential grants at the current kids only: the index
grant at the directory's `index_kid` and each scope grant at the kid the
directory pins for its scope (a grant at an older kid, or at a kid no
directory pins yet, is never served). The Station keeps one grant per
(device, type, scope, kid), the one of the highest `dir_counter`, so at
most 1,025; the bound is 2,048. `lock` is this host's newest lock
statement ([credentials.md](credentials.md) "Unlock"), `null` when it has
none:

```json
{
  "v": 1,
  "directory": {"statement": "<base64: statement bytes>", "signature": "<base64: r‖s>"},
  "grants": [
    {
      "signed": {"statement": "<base64: statement bytes>", "signature": "<base64: r‖s>"},
      "encapped_key": "<base64: 32 bytes>",
      "ciphertext": "<base64: ciphertext and tag>"
    }
  ],
  "lock": {"statement": "<base64: statement bytes>", "signature": "<base64: r‖s>"}
}
```

A read gives a statement newer than the one the host applied to `atem
runtime` before it goes on: the runtime judges it, keeps it, and locks the
host when `locked` is set (exit 4). The runtime asks `GET device` itself
each time its Station link comes up.

Before the account's first directory: 200 with `"directory": null` and
`"grants": []`; the host takes it as an empty list of names
(exit 1 when a verified grant or its floor shows a directory existed: a
withheld one). Never a 404 for it.

**`POST read`.** One of three forms a request:

- manifests only, of 1 to 64 scopes (no fetch logged):

```json
{"v": 1, "form": "manifests", "scopes": ["0742bd68d9c1d7178efa480b1b7f180aafd09f03b101ecfd1e75ace92f8a75ad", "b361db0b77ffb7687f3a9bc64a04d0a590aae47e33ccdc83b2479db7ec25ec34"]}
```

  answered with the manifests served, keyed by the scope asked:

```json
{
  "v": 1,
  "manifests": {
    "0742bd68d9c1d7178efa480b1b7f180aafd09f03b101ecfd1e75ace92f8a75ad": {"statement": "<base64: statement bytes>", "signature": "<base64: r‖s>"}
  }
}
```

- display names only, of 1 to 1,024 names of one scope (no fetch logged; no
  host asks it: the list of names has them):

```json
{"v": 1, "form": "names", "scope": "0742bd68d9c1d7178efa480b1b7f180aafd09f03b101ecfd1e75ace92f8a75ad", "names": ["05257062f9b33f709e6a9d5c331507478b11a34d50dea4da084a7dbd460955df", "d57ab744d868130372b2509032e493ebc40f6a6fb2c99c5c23431d82c85a1046"]}
```

  answered with each row served, keyed by the name asked, without its value:

```json
{
  "v": 1,
  "rows": {
    "05257062f9b33f709e6a9d5c331507478b11a34d50dea4da084a7dbd460955df": {
      "row": {"statement": "<base64: statement bytes>", "signature": "<base64: r‖s>"},
      "name": "c1.3c4d5e6f.srKysrKysrKysrKysrKysrKysrKysrKyAdlmpSs9vU/6Saw40wEz3xhORPvNv+UrCNkQAVXRj+SG"
    }
  }
}
```

- one value (the Station logs this fetch):

```json
{"v": 1, "form": "value", "scope": "0742bd68d9c1d7178efa480b1b7f180aafd09f03b101ecfd1e75ace92f8a75ad", "name": "05257062f9b33f709e6a9d5c331507478b11a34d50dea4da084a7dbd460955df"}
```

  answered with its row and both texts:

```json
{
  "v": 1,
  "rows": {
    "05257062f9b33f709e6a9d5c331507478b11a34d50dea4da084a7dbd460955df": {
      "row": {"statement": "<base64: statement bytes>", "signature": "<base64: r‖s>"},
      "value": "c1.3c4d5e6f.oqKioqKioqKioqKioqKioqKioqKioqKi54FkkDHZjOyHZqq1nYDlDJY/kGicV4uH3egMCX3DirOJagsBgG0pEutsoV7cwFhXh7AYfbblLBHrN/w7+d3DUKQR",
      "name": "c1.3c4d5e6f.srKysrKysrKysrKysrKysrKysrKysrKyAdlmpSs9vU/6Saw40wEz3xhORPvNv+UrCNkQAVXRj+SG"
    }
  }
}
```

The Station serves a manifest, and a scope's rows, only for a scope this
device is granted at the kid the current directory pins, and a row only for a
name the scope's current manifest lists, at that manifest's version.
**Consistency** (Astation's): both replicas use one Postgres database; a
commit replaces the directory, the manifests and the rows in one transaction,
and counters only rise; each request reads one snapshot, with no cache. So no
per-session cursor is needed, and a database restore is the floor jam "Floors"
names. What remains is the race of a write between two of a read's requests,
which the host takes care of ("Reading", "A write between a read's requests").
**What it doesn't serve it leaves out of a 200** (`{"v": 1}` when nothing): a
scope not in the directory, not granted at its current kid, or unknown; a name
not listed. Never an error for one missing item, so one scope can't fail a
batch, and the host's own rules decide from signed data what a missing one
means (a granted scope's manifest or a listed name's row that doesn't come:
exit 1, never a fallback). The host labels nothing it didn't ask for and
checks each statement's own fields against what it asked.

**Refusals**, each with the body `{"error": "<code>", "detail"?: "<words>"}`:
`error` is one of the fixed codes below (`[a-z_]`, at most 64 bytes);
`detail` is plain words (printable, no control or format characters, at
most 256 bytes). A host strips whatever else a Station sends there and
cuts each at its bound before it reaches a terminal.

```json
{"error": "invalid_request", "detail": "1 to 64 hmacs a request"}
```

- 400 `invalid_request`: not strict JSON (the core's strict reader: a
  duplicate key at any depth refused), another `v`, an unknown `form` or
  field, an hmac that isn't 64 lowercase hex characters, none or too many
  asked (more than 64 scopes or 1,024 names), one asked twice, a missing
  `?id=`, a `Content-Type` other than `application/json` (400, not 415);
- 401 `unauthorized`: no session, or one that expired or was refused, as
  the relay's other APIs;
- 403 `forbidden`, judged at the Station's device-list head: the session's
  host isn't current (removed, never added), the session is bound to no host
  yet ("this session names no host yet"), `?id=` isn't the bound host, or the
  session is a service's or a manager's;
- 413 `too_large`: a request body over 256 KiB;
- 429, in two forms: the cred routes' per-device limit sends the JSON body
  (`rate_limited`) with `Retry-After`; the Station's per-IP limit runs before
  any route and answers in plain text with `x-ratelimit-after` and no JSON
  body. Both are exit 1, and the reader shows either plainly (`429
  rate_limited`, or `429 rate limited (<its plain words>)`), never a parse
  error;
- 5xx: the Station's own fault. A value read the Station can't commit with its
  fetch log after 8 tries (a serialization conflict) is 503: the host takes it
  as any refusal, exit 1 (`503 unavailable`), and a read again clears it.

A host takes any answer but 200 as the Station refusing: exit 1
(`cred_unavailable`), its status and error code (or its plain words) in
the detail, and it retries nothing on its own.

**Bounds.** A request body at most 256 KiB; a response body at most 16
MiB: a host caps it while it reads it, never after (a `Content-Length`
above it refused before any byte, a body without one refused once it
passes the bound, the rest left unread: exit 1; `wire::read_response`,
`wire::read_capped`); a statement at most 256
KiB, as the core refuses one before decoding its fields (a full directory
is about 105 KB, a full manifest about 94 KB); at most 64 scopes a
manifest-only read (a host with more asks in several), 1,024 names a
display-name-only read (a manifest's most), one name a value read, 2,048
grants a `GET device`.

**Fetch log** ("What each side stores", `cred_fetch_log`): an entry for each
row a `value` read serves, written in the read's own transaction: no log row,
no value. Astation keeps one entry per (device, scope, name, version), with
its first fetch, its last fetch and a count, upserted in that transaction: it
keeps who fetched which version and when it first did, and a host that loops
on `atem cred get` can't grow the table without bound. Entries are kept 365
days after their last fetch. None for a `manifests` or a `names` read, nor for
`GET device`. The Station never serves a value outside the `value` form.
Statements go out as the exact bytes the Station checked at upload.

**Readers.** The host reads an answer strictly too (a duplicate key
refused), ignores a response field it doesn't know (only signed data
decides), and refuses a body without `"v": 1`. The Station refuses a
request field it doesn't know (400), so a host never sends one it would
ignore. The stand-in (`FileStation`) refuses a request as the Station
does: another `Content-Type`, a duplicate key, an unknown field, all 400
`invalid_request`. **The host follows no redirect:** its client is built
with redirects off (`wire::http_client`) and its reader takes any 3xx as
the Station refusing (exit 1), so a session token is never sent to
another origin.

### Commands

atem, read-only (needs a pairing: `auth::require_pairing`). `atem status`
shows the lock state, since when and why. **Not implemented:** `atem cred add`.

```
atem cred get <name> [--repo <remote>] [--project <address>] [--global]
                      # value only → stdout (an Agora connection: its App ID)
atem cred run <name>… [--env-file <file>] -- <command>
                      # the command with them in its environment (credentials.md "`atem cred run`")
atem cred list [<name or service>] [--repo <remote>] [--project <address>] [--global]
                      # name, service, where, usable here, description; never values
atem cred default <service>[:<name>] [--clear]
                      # what a service alone means, here; the service alone shows it
atem cred request <name> --why "<reason>"
                      # asks the managers for one that can't be used here (credentials.md "Requests"); prints the request's id
atem status           # verified? safety code, locked? (the only status command)
atem cred unlock      # ask the custodians to unlock now (get asks too, when it finds the host locked)
atem cred lock        # wipe keys from agent memory now and stop the agent; kept over a restart
atem cred add <name> [--global]
                      # optional: opens the add dialog on the Mac; value typed there
```

The value goes to stdout exactly as stored; a newline follows it only
when stdout is a terminal, so `atem cred get NAME > file` and a pipe get
its very bytes (a PEM key's own final newline included).

A usage error also exits 2: clap's own (an unknown flag, a missing name,
`--project` with `--global`), told apart from "not in the list" by its
stderr, which starts with `error:` and shows the usage, where "not in the
list" says `atem cred: No such credential: <name>`. A usage error atem
finds itself (a `--repo` that is no remote, a flag inside a session) exits
1, its stderr starting with `atem cred:`.

With the keys locked (or no cred agent running), `atem cred get` asks for an
unlock and waits for it ([credentials.md](credentials.md), "Unlock"): in an
agent session for that session alone, and after the owner's denial no other
in that session; from a terminal outside any session (stdin and stdout a
terminal, and no agent in its verified process ancestry, the check `atem
task` uses) for the whole host. A script outside both exits 4 at once, asking
nothing. There is no command that lowers a floor ("Floors").

`atem cred get` exit codes, and the `credentials` launch mode's refusal for
the same case ("The `credentials` launch mode"):

| Code | Meaning | Launch refusal |
|---|---|---|
| 0 | Found; the value is on stdout | (the launch goes on) |
| 1 | Anything else, no value printed, and never a fallback: the Station unreachable or refusing; a granted scope's manifest, or a listed name's row, that doesn't come; a running cred agent that doesn't answer or is from an older build; a signer absent from this host's committed device list; a service with several credentials and no default; a connection asked for a value it doesn't have; a runtime that can't be asked, or a place that can't be told yet (Atem's reading: #236 lists 0 and 2–6, which leave these out) | `cred_unavailable` |
| 2 | Not in the list of names | `no_key`: no scope holds a key |
| 3 | `Denied`: the owner denied the caller's session it (credentials.md "Requests"). In the list, but in none of the caller's scopes; `--project` names one this host isn't in; a scope the order reaches is in the directory, and this read's grants hold no grant for it at the kid the directory pins (an older kid's grant included); or no index grant for the directory's `index_kid` | `cred_no_grant` |
| 4 | The cred agent is locked, open for other sessions only, or not running, and the unlock was denied, timed out, or not asked (a script) | `cred_locked` (refused at once, no unlock asked). Kept apart from exit 1: a locked or absent agent is 4, a running agent that fails to answer is 1 |
| 5 | Not paired, the device isn't verified, no device list is pinned (`atem pair` pins one), or the pinned list is held, frozen or faulted (named in the detail) | `cred_unavailable` |
| 6 | Integrity failure, no value printed: a malformed statement, a bad signature, a signer removed, demoted, a service or not P-256, a directory below the floor or other bytes at it, a manifest that isn't its pin (counter, hash, kid), a row that isn't its manifest entry, a `ct_hash` that isn't the text's, a value that doesn't open | `cred_integrity` |

Astation:
- **Credentials tab:** add, update and delete per scope, each
  behind Touch ID.
- **Devices tab:** verify by safety code, tick projects, revoke.
- **Fetch log** for each credential: which device fetched which version.

Memory names a credential like this: "DialF's OpenAI key is cred `openai`
(repo scope)."

### The `credentials` launch mode

**Agreed with Astation** (#236 7671136081). The code: `resolve_anthropic`
(`Reader::refresh_key` in `src/creds/read.rs`), the launch's resolve and its
refusals (`runtime/agent_auth.rs`, `runtime/agent_auth_bridge.rs`), the
refreshes (`creds::read::KeptRows`, `runtime/cred_launch.rs`), and the
worker's key proxy (`runtime/worker_creds.rs` over `runtime/key_proxy.rs`).
agent-auth.md defines the sign-in modes a profile allows (`none`, `env`,
`oauth`, `credentials`), the ops that carry them and how a launch reports a
refusal; this section is the `credentials` mode's contract.

In this mode a Claude Code agent gets its Anthropic credential (and a Codex
agent its OpenAI key: "Codex" below) from the account's Credentials, through a
per-session proxy on 127.0.0.1 held by the session's worker
(`src/runtime/key_proxy.rs`, behind a `KeySource` over `resolve_anthropic`).
The agent never holds the credential: its environment gets
`ANTHROPIC_BASE_URL=http://127.0.0.1:<port>` and a random per-session
`ANTHROPIC_AUTH_TOKEN`, and the proxy injects the real credential upstream.
(The random token avoids Claude Code's custom-API-key prompt: on Claude Code
2.1.302 a random `ANTHROPIC_API_KEY` instead asks "Do you want to use this API
key?", defaulting to No. The agent-to-proxy hop is plain HTTP on loopback by
necessity; it carries only the session token, never the credential.)

**Where it looks.** The session's own scopes, in the order of
`credentials.md` "Lookup": its workspace's repo, its project, this host,
then `global` (`HostBridge::credential_place`), judged at the launch and
again at each refresh. While they can't be told ("The host's read
path"), a launch is refused `cred_unavailable`, and a refresh answers it.

**The scope is one unit.** `resolve_anthropic` takes the scopes in order and
stops at the first that holds `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or
`ANTHROPIC_BASE_URL` (names match case-insensitively, as everywhere). The
credential, its kind and `ANTHROPIC_BASE_URL` all come from that one scope:
one scope's base URL never goes with another's key. On the way:
- a row in this host's scope kept to other sessions counts as not there
  (`credentials.md` "For one session");
- a scope not in the directory is passed over;
- a scope in the directory that this read's grants don't hold at the kid
  the directory pins (an older kid's grant included) stops the resolution
  with `cred_no_grant` (never a fallback to the next scope, as in `atem
  cred get`'s rule);
- a granted scope whose manifest doesn't come, or whose needed row doesn't,
  stops it with `cred_unavailable`;
- a granted scope that holds none of the three names is passed over.

Each refusal carries one of the details `base_url_only`, `both_kinds`,
`key_invalid`, `base_url_invalid`, `no_index_grant` or `none`, with the scope
and name in its text:

- A scope that holds `ANTHROPIC_BASE_URL` and no key stops the resolution with
  `no_key`, `base_url_only`: its base URL never falls through to the next
  scope's key, and no silent upstream is chosen.
- A scope that holds both `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN`
  stops it with `no_key`, `both_kinds` ("keep one"): no silent pick.
- An API key goes upstream as `x-api-key`, an auth token as
  `Authorization: Bearer <token>` (the proxy strips the agent's own auth
  headers first). Either must be 1 to 4,096 bytes of visible ASCII
  (0x21–0x7e), so it can't break a header; otherwise `no_key`,
  `key_invalid`.
- `ANTHROPIC_BASE_URL`, when the scope holds it, must be `https://`, then a
  DNS name, an optional `:port` (1–65535, no leading zero), and an
  optional path, in visible ASCII only, with no `?` or `#`, at most 2,048
  bytes; otherwise `no_key`, `base_url_invalid`.
  - The labels: each of 1 to 63 letters, digits and hyphens, none starting
    or ending with a hyphen, joined by single dots, at most 253 bytes. So
    no user info, and no empty label or trailing dot.
  - The host is accepted only when a WHATWG URL parser (Rust's `url` crate, as
    `url::Url::domain().is_some()` in the key proxy; browsers) classifies it
    as a domain, never as an IPv4 or IPv6 address. Exactly WHATWG's rule: the
    "ends in a number" test on the last label (after dropping one trailing
    empty label, which the label rules already refuse). The last label must
    not be decimal digits only (which covers a leading-zero octal label such
    as `0177`), nor `0x` or `0X` followed only by hex digits, none included
    (`0x` alone is the number 0). Every other label follows only the label
    rules: an all-digit middle label is fine (`https://api.123.example.com/v1`
    is accepted). So `https://0x7f000001`, `https://0x7f.0x0.0x0.0x1` and
    `https://0x` (which WHATWG reads as 127.0.0.1, 127.0.0.1 and 0.0.0.0),
    `https://0177.0.0.1`, `https://10.0.0.1/v1` and a bracketed IPv6 literal
    are refused. Neither stricter nor looser than WHATWG on the last label, so
    the reader and the proxy agree on every host the label rules allow.
  - `http:` is refused, a loopback host included: the proxy would send the
    real credential in clear to whatever listens on that port, and any OS
    user on the box can listen on a free loopback port.
  - Without it the upstream is `https://api.anthropic.com`. The proxy
    follows no redirects.
  - The vectors' cases include those above, `https://[::1/x`, `https://-/`,
    `https://a..b`, and a port with a leading zero (`:08443`) or of 0.

The vectors' `resolve_anthropic` cases ("Test vectors (build step 5)")
derive each outcome from these rules.

**`check: "key"`.** The mode's check is that a credential resolves. The
launch resolves it before the spawn, and a refusal spawns nothing.

**Refusals.** A refused launch fails with one code and a detail; the exit-code
table in "Commands" maps each to `atem cred get`'s exit code.

| Code | When |
|---|---|
| `no_key` | No scope in the order holds a key or a base URL; or the scope that does holds a base URL alone, both kinds, or a value that isn't usable (the readings above) |
| `cred_no_grant` | A scope the order reaches is in the directory and this read's grants don't hold it at the kid the directory pins, or no index grant for the directory's `index_kid` |
| `cred_locked` | The cred agent is locked or not running. Refused at once; a launch never starts an unlock. The app shows it naming `atem cred unlock` on that host and doesn't retry on its own. A running agent that fails to answer is `cred_unavailable` |
| `cred_integrity` | Any check of "Reading" failed (exit 6 there): a malformed statement, a bad signature, a signer removed, demoted, a service or not P-256, a directory below the floor or other bytes at it, a manifest that isn't its pin, a row that isn't its manifest entry, a `ct_hash` that isn't its text's, a value that doesn't open |
| `cred_unavailable` | Anything that can clear without a change to the account's Credentials (exit 1 or 5 there): the Station unreachable or refusing, a granted scope's manifest or a needed row that doesn't come, the host not paired or verified, no pinned device list or one held, frozen or faulted, a running cred agent that doesn't answer or is from an older build, a signer absent from this host's committed device list |

**Before the spawn.** The launch removes the provider's key names from the
agent's environment (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
`ANTHROPIC_BASE_URL`) and runs agent-auth.md's settings check, as the
`oauth` mode does; resolves the credential; starts the proxy in the worker
(so it survives `atem runtime restart`); and hands the worker the first
credential over the worker socket, never in `spec.json`, the environment,
`runtime.log` or a session log.

**While the session runs.** The proxy keeps the credential in the worker's
memory only. The worker is non-dumpable (`PR_SET_DUMPABLE=0`, as the cred
agent) and wipes the credential when it drops it. The agent's
`ANTHROPIC_AUTH_TOKEN` is at least 128 random bits from the OS, compared in
constant time.
- It resolves again about every 60 s and right after an upstream 401, at
  most one refresh after a 401 in 10 s. A refresh re-verifies the
  directory (against the floor), this read's grants, the manifest and that
  the cred agent is unlocked. It reads the row again only when the
  manifest's entry changed (so a session doesn't add a fetch-log entry a
  minute); otherwise it re-verifies the row it kept, its signer at the
  current committed head included. Then it swaps to the new credential, if
  any.
- A refresh that ends in `cred_locked`, `cred_no_grant`, `no_key` or
  `cred_integrity` drops the credential at once; until a refresh resolves
  one again, the proxy answers the agent's requests with an error naming
  the code (the response's shape is key_proxy.rs's).
- `cred_unavailable` keeps the last credential for at most 10 minutes after
  the last refresh that resolved, the host's cred agent unlocked, then drops
  it (Atem's reading: a Station
  outage doesn't stop a running session at once, and a removed grant still
  ends it within that bound once the Station serves the new state; a
  Station that withholds it keeps the old one resolving: withholding, see
  "Floors").
- `atem cred lock` tells a running runtime (never starting one), which tells
  every worker holding a credential to drop it at once. Without a runtime,
  or if that message is lost, the worker's next refresh drops it (within
  about a minute): a refresh no runtime can be asked for, or that the
  runtime leaves unanswered for 30 s, has the worker ask the cred agent
  itself, and one locked, open for other sessions only, or stopped (`atem cred lock` stops it) drops the
  credential at once (`cred_locked`); only an unlocked agent (a runtime or
  Station failure alone) keeps it within the 10 minutes.

**On the host** (Atem's readings where the text above leaves a case open):
- **Which launches.** Every launch of a profile listing `credentials`:
  `host_launch` (naming it or defaulting to it), a delegated sender's
  launch. A Claude profile
  whose `args` pass `--settings` is skipped when `runtime.toml` loads (and
  so is a Codex `credentials` profile whose `args` pass `codex_args`'s,
  "Codex" below); a launch whose
  arguments pass one anyway
  (`CLAUDE_CLI_ARGS`) is refused `settings_args` before anything is read,
  in every mode (agent-auth.md §1). The
  settings check also refuses a settings file setting `ANTHROPIC_BASE_URL`
  (it is one of the provider key names): it would take the agent past its
  proxy.
- **A refusal.** The report says `check: "refused"` with the code; the
  launch is `failed` with the detail `the account's credential wasn't
  resolved (<code>): <words>` (the read's detail word, then its words
  naming the scope and name; never a value; at most 1,000 bytes, plain);
  `runtime.log` names the code.
- **The hand-off.** The credential goes to the worker in its `start` (the line
  built in one buffer of exactly its size, counted first, and wiped once
  written), and later in `credential` answers, on the worker's same-user
  socket; the worker wipes every line it read once decoded, whatever the
  outcome, and copies (wiping the old) a line buffer that must grow. The
  proxy's address and token are the worker's: the runtime never learns the
  token, and neither goes into `spec.json`, the worker record or argv. The
  worker sets `PR_SET_DUMPABLE=0` (Linux) as soon as it reads a `credentials`
  spec, and locks the pages of the key's own buffer (`mlock`, best effort: a
  failure logged once, never fatal), never the whole process: the worker runs
  many threads, and `mlockall` with `MCL_FUTURE` would count every later
  thread stack and malloc arena against a finite `RLIMIT_MEMLOCK` until one
  failed mid-session. The agent, a fresh `exec`, is dumpable as usual.
  Residuals: the reader's and the JSON parser's buffers, hyper's, reqwest's
  and the TLS stack's copies, none locked.
- **One Station client.** The runtime keeps one `HttpStation` (its runtime
  and pooled TLS connection) across the refreshes of every session, made
  again when the Station's origin, this device or the pairing's session
  changes; one read uses it at a time.
- **Refreshes.** The worker asks (`credential_refresh`, one at a time,
  answered by its `seq`) every 60 s, at once after an upstream 401 (the
  proxy invalidates at most once in 10 s), and every 10 s while it holds no
  credential and requests come (so an unlock serves again within about 10
  s). With no runtime to ask, an ask unanswered for 30 s, or an answer of
  `cred_unavailable` (the runtime checks the cred agent first, but a
  failure before it asked is possible), it asks the cred agent itself
  (its `status`, never starting one): locked or not running drops the
  credential at once (`cred_locked`, voiding earlier asks; a probe older
  than a resolve that came meanwhile drops nothing), unlocked or no answer
  counts as `cred_unavailable`. The 10 minutes and
  the 30 s run on the boot-time counter, which counts a suspend, as the
  delegated clock does.
- **Still allowed?** Each refresh first checks that the session may still
  hold a key: the profile it was launched with (recorded in the worker's
  record) still in use and listing `credentials` (an entry `runtime.toml`'s
  load skipped isn't), a device list pinned and opening; and the resolve's step
  1 (paired, verified, the list serving). Otherwise the answer is
  `cred_unavailable` marked `drop`: the credential goes at once, nothing
  read (`atem unpair` included). The launcher's own later loss of
  authority isn't checked: the refresh re-checks the account's
  Credentials and the cred agent, as above, not who launched (Atem's
  reading of this section).
- **The launch's guard first.** A launch whose spawn guard already refuses
  it (its sender's authority, hosting, its approval; a delegated launch's
  fences and expiry) reads no key: the resolve is skipped. When the guard
  passes again by then (it re-reads `runtime.toml`), the launch is
  prepared again, twice at most; a launch that still reaches its spawn
  without its key waits (`NotSpawned::Wait`: queued again and prepared
  again, never `outcome_unknown`, a delegated launch's least of all); one
  whose guard still refuses is refused at its spawn. A delegated
  launch's own spawn check (revocations among its conditions), which marks
  the launch let go, runs once, at the spawn. The runtime resolves each off its async threads with
  the rows kept since the session's launch (`KeptRows`: the signed rows and
  their `c1.` texts, never a value); a row whose manifest entry (version,
  `ct_hash`) is unchanged is checked again by the core's `check_row` and
  opened again by the cred agent, not fetched. A new runtime keeps no rows:
  its first refresh of an adopted session reads them again (one fetch-log
  entry per row).
- **`atem cred lock`** writes the lock by command to `cred/host_lock.json`,
  locks the keys and writes it again (a grant that the agent accepted in
  between removed it), then sends a running runtime `cred_lock` (never starting one; it waits up to 5 s for `Credentials
  dropped`), which sends every `credentials` session's worker an unasked
  `credential_refused` `cred_locked`: the credential goes at once, and an
  answer to a refresh asked before it is ignored, so a resolve that finished
  just after the lock never brings the key back.
- **Debug builds only:** `ATEM_TEST_CRED_UPSTREAM=http://127.0.0.1:<port>`,
  read once by the runtime, and by `atem cred run` for a connection, points
  a resolved credential at a loopback fake (the key proxy then allows `http`
  to it) with a dummy value,
  `atem-test-<SHA-256 of the value>`, never the value itself; and
  `ATEM_TEST_CRED_REFRESH_MS`, read by the worker, shortens its refresh and
  its answer wait; both for the binary tests.
- **Not implemented:** Claude Code's background sessions (a process the worker
  doesn't own) that outlive the worker find no proxy at their
  `ANTHROPIC_BASE_URL`; a 0600 Unix socket (`ANTHROPIC_UNIX_SOCKET`) in
  place of the loopback port.

**Codex.** A Codex agent gets the account's **OpenAI key** the same way (#236
7903606597), under the same project, scope, refresh, lock and refusal rules:
- **The credential kind.** `OPENAI_API_KEY`, sent upstream as `Authorization:
  Bearer <key>`; the scope's base URL is `OPENAI_BASE_URL`, under
  `ANTHROPIC_BASE_URL`'s rules, else `https://api.openai.com/v1`. A base URL
  means what its provider's own SDK means: `ANTHROPIC_BASE_URL` has no `/v1`,
  and `OPENAI_BASE_URL` is the value as OpenAI's SDKs take it, its `/v1`
  included (such as `https://openrouter.ai/api/v1`, an Azure resource's
  `https://<res>.openai.azure.com/openai/v1` or a LiteLLM server's
  `https://<host>/v1`), as `atem cred get OPENAI_BASE_URL` gives it to any
  script; the key proxy maps Codex's `/v1/<path>` to `<base>/<path>`. An
  `OPENAI_BASE_URL` that is exactly OpenAI's host with no path
  (`https://api.openai.com`, with or without a trailing slash) is refused at
  resolution, `no_key`, `base_url_invalid`, saying it takes `/v1`: it would
  404 every turn. This is the host's reader's rule only (not the shared core's
  `base_url_ok`); any other host with no path stays valid, as a gateway may
  have none. `resolve_openai` (the same function, for `KeyFamily::OpenAi`)
  takes the scopes as `resolve_anthropic` does, stopping at the first that
  holds `OPENAI_API_KEY` or `OPENAI_BASE_URL`; an Anthropic key in a scope
  counts for nothing; there is one key kind, so no `both_kinds`. The vectors'
  17 `resolve_openai` cases ("Test vectors (build step 5)") derive each
  outcome.
- **A custom model provider, not `OPENAI_BASE_URL`, and why** (from Codex's
  source at `rust-v0.173.0`; #236 7904065698). Codex 0.173 reads
  no `OPENAI_BASE_URL` for its model calls (only its sandbox's network
  proxy does), and its built-in `openai` provider authenticates with its
  stored login (`auth.json`: a ChatGPT login or a stored key), not
  `OPENAI_API_KEY`; pointed at the proxy with `openai_base_url`, it would
  send the user's ChatGPT access token there, and open a WebSocket. So Atem
  defines a provider of its own, last, on Codex's command line: `-c
  model_provider="atem_<random>"` (a fresh id per launch, no dot, so no
  configuration layer can name it) with that provider's `name="Atem key
  proxy"` (never "OpenAI", which Codex reads as its built-in provider's),
  `base_url="http://127.0.0.1:<port>/v1"`,
  `env_key="CODEX_ATEM_PROXY_TOKEN"`, `wire_api="responses"`,
  `requires_openai_auth=false` and `supports_websockets=false`, after
  `--no-daemon`. Codex then sends every turn as `POST <base_url>/responses`
  (SSE) with the `env_key` variable's value as `Authorization: Bearer`,
  ahead of any stored login, and fails, never falls back, when it is
  missing; it fetches no `/models` and opens no WebSocket. `--no-daemon`
  (any non-feature `-c` forces it too) keeps the TUI off a shared
  background server whose environment and configuration would serve the
  requests instead.
- **The environment.** `CODEX_ATEM_PROXY_TOKEN` (the session token) and
  `127.0.0.1` in `NO_PROXY` and `no_proxy`. The token's name starts
  `CODEX_` because Codex loads `$CODEX_HOME/.env` over its environment
  before it starts and sets every name in it but those (`arg0`'s
  `load_dotenv`, `ILLEGAL_ENV_VAR_PREFIX`, Codex 0.173), so that file can't
  replace it; a `.env` naming a proxy variable is refused (below).
  Removed: every `OPENAI_*` (keys, base URLs, organization and project,
  workload identity),
  `CODEX_API_KEY`, `CODEX_ACCESS_TOKEN`, `CODEX_OSS_*`,
  `CODEX_EXEC_SERVER_URL`, `CODEX_GUARDIAN_DECISIONS_API_KEY`,
  `CODEX_AUTHAPI_BASE_URL`, `CODEX_REFRESH_TOKEN_URL_OVERRIDE`,
  `CODEX_REVOKE_TOKEN_URL_OVERRIDE` and `CODEX_AGENT_IDENTITY_*`. Atem
  never sets `forced_login_method` or `CODEX_API_KEY`: on a mismatch with
  the user's stored login Codex logs out and deletes it. The user's own
  `CODEX_HOME` stays, so Atem's hooks and rollout reading work as for any
  Codex session; a login stored there, ChatGPT's or an API key, isn't used
  for the model's requests (only, as without Atem, for side traffic,
  below) and isn't refused: it is the user's own, not the account's, and
  readable by any process of theirs in every mode.
- **Refused before the spawn.** Codex's equivalent of Claude Code's
  `--settings`, in this mode only (`-c` is how a user picks settings in the
  others): `-c`/`--config`, `-p`/`--profile`, `--oss`, `--local-provider`,
  `--remote`, `--remote-auth-token-env`, `--enable` and `--disable` in any
  of their forms, `--` (Atem's own arguments go last, and after it Codex
  would read them as its prompt), and a subcommand other than the
  interactive TUI (a lowercase word where Codex reads one, `resume` and
  `fork` included: an exact list would fail open on Codex's next
  subcommand; a prompt of one lowercase word reads as one too), in
  `CODEX_CLI_ARGS` or the profile's `args` (a profile listing `credentials`
  with them is skipped): `codex_args`. Codex's admin configuration, which
  outranks `-c` (`/etc/codex/requirements.toml`,
  `/etc/codex/managed_config.toml`), forcing a model provider or a base URL
  (a key at any depth holding `model_provider` or ending in `base_url`,
  conservative: only `model_provider` could replace Atem's provider of a
  random id), or there and not readable as TOML: `settings_key`, as Claude
  Code's managed settings with a key. Codex's `.env` (`$CODEX_HOME/.env`,
  else `$HOME/.codex/.env`) naming `NO_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`
  or `ALL_PROXY` (any case; or there and unreadable): `settings_key` too,
  since it would replace Atem's `NO_PROXY` or send the session token
  through a proxy. A project's
  own `.codex/config.toml` can't set a provider or a base URL (Codex's
  project-local denylist), and the user's `config.toml` and
  `/etc/codex/config.toml` sit below `-c`.
- **The proxy.** The same `key_proxy.rs`, speaking OpenAI's API
  (`Api::OpenAi`): `POST /v1/responses`, and `POST
  /v1/memories/trace_summarize` (Codex's `memories` feature, off by
  default, which the user's `config.toml` can turn on: the same upstream
  and key; Atem's choice), each `/v1/<path>` going to the base URL +
  `/<path>`; a
  WebSocket upgrade is 426 (Codex falls back to HTTP at once); any other
  path 404, another method 405; the proxy's own errors in OpenAI's shape,
  `{"error":{"message","type","code"}}`, with the refusal's code where there is
  one. The `Host` and token checks, streaming, the 401 refresh and the
  limits are Claude Code's.
- **Residuals** (none exposes the account's key).
  - As Codex's default shell policy passes `*KEY*`/`*TOKEN*` variables to
    the commands the agent runs, the session token reaches them: it is
    good only for this session's proxy.
  - Codex's other traffic (its metrics to `ab.chatgpt.com`, an update
    check) carries no token and is unchanged; a login stored in
    `CODEX_HOME` (ChatGPT's or an API key) goes, as without Atem, with its
    side traffic (analytics to `chatgpt_base_url`, ChatGPT-backend calls),
    never with the model's requests.
  - Admin configuration Atem doesn't read: macOS's managed preferences
    (MDM, `com.openai.codex`, its `requirements_toml_base64` and
    `config_toml_base64`) and a ChatGPT business login's cloud
    requirements can force another `model_provider` above `-c`; Codex then
    uses the admin's provider with its stored login (a fallback the proxy
    sees as no requests).
  - Codex's `respect_system_proxy` feature (macOS's system proxy) can put
    a proxy between Codex and its key proxy, which then sees the session
    token.
  - OpenAI's own 401 body echoes a masked key (its last four characters)
    through the proxy, as the upstream sent it.
  - FedRAMP keys (`sk-proj-fedramp-`, `sk-svcacct-fedramp-`) aren't
    supported: Codex derives their `X-OpenAI-Fedramp: true` header from its
    own key, here the session token.
- **Checked with the real Codex**: `tests/codex_credentials_real.rs`
  (ignored; `ATEM_REAL_AGENTS=1`, a debug build) launches the real CLI in
  this mode against a fake upstream with a dummy key (no API call),
  checks one turn reaches it through the proxy with the dummy as a bearer
  token, that Codex never sees the key, and that a stored `auth.json` is
  left byte for byte.

**What it doesn't change.** The agent still runs with the user's
permissions. It can run `atem cred get ANTHROPIC_API_KEY` (a Codex agent
`atem cred get OPENAI_API_KEY`), or speak to the cred agent's socket, as
any process of the user can: there is no `atem cred get` guard (#255). The mode
keeps the credential out of the agent's environment, its transcripts and
its own settings, not out of reach of the user's own processes.

## What each side stores

A plain credential value is never written to disk anywhere.

**Astation (Mac):**
- Signing key: Secure Enclave, can't be extracted.
- Encryption key, `K`: Keychain items, `WhenUnlockedThisDeviceOnly` (never
  synced to iCloud), each sealed by a Secure Enclave key so a copied Keychain
  is useless on another Mac.
- Pinned device keys (device, device signing, unlock-auth) and counters:
  Keychain.

**A custodian of unlock custody (any current P-256 manager: Mac, iPhone or
Android):** a floor per host and a release log ("Unlock custody (#234)").

**The manager that writes credentials (any current P-256 manager):**
- The index key and the scope keys, in its platform keystore (on the Mac,
  Keychain items sealed by the Secure Enclave as above). Not in the
  Recovery Kit; a manager-to-manager handoff comes later.
- Its own credentials floor: the newest directory and manifests it signed
  or verified ("Writing").
- Credential values: only in memory while writing or rotating.

**atem (`~/.config/atem/cred/`, directory 0700, all files 0600; `CredPaths` in `src/paths.rs` is the one definition):**
- `device_keys.sealed`: the device key, the device signing key and the
  account keys (`K` and its previous keys, as granted), encrypted with the
  current storage key, which the device list's custodians hold (unlock
  custody).
- `device_keys`: the same keys in plain, only from `atem pair` until its
  first custody rotation completes.
- `device_keys.sealed.next`: exists only during a custody rotation (from
  its begin to its completion); `device_keys.sealed.prev`: the file a
  rotation replaced, kept while a custodian may hold only its key ("Who
  holds which file's key"), deleted after a rotation that followed a
  custodian's removal or demotion; `device_keys.sealed.swap` only during an
  unlock's swap of `.prev` back in.
- `custody_floor`: unlock custody's floor (its highest epoch, latest
  rotation and alarm), only rising, which a rewritten `state.json` can't
  lower.
- `unlock_auth_key`: unsealed Ed25519 key that can only ask for an unlock.
- `repo_names.json`: the readable repo key of each `h1.` repo
  hash, per account. No secrets.
- No local copy of the credential grants: the grant set of a read is exactly
  the verified grants that read's `GET device` returned, and a second copy
  must never decide anything. Each cred-agent op carries the grant it uses.
- `cred/state.json`: the pinned Astation keys, what a pairing holds before
  its keys are verified, the home Astation (the one the current keys were
  verified with), a revocation the paired Astation told, unlock
  custody's state (its write log, rotation, who holds which file's key,
  alarm; started at every pairing's pin) and `K`'s key book (the states it
  applied, the pending items, the migration report). Every
  read-modify-write of it holds an `flock` on `cred/state.lock`, so the cred
  agent and other atem commands never drop each other's changes, and a
  rewrite keeps every top-level field it doesn't know.
- `cred/cred_names.json`, `cred/cred_defaults.json`: the list of names as
  last read and the defaults set on this host, in the clear, for the paired
  account ("The host's read path"); no value, gone with the
  pairing.
- `cred/cred_floors.json`: the credentials floor per account (`(counter, hash
  or none)`: "Floors"), beside `state.json` and under its lock, written
  atomically, only ever raised.
- `agent.log`; the agent socket (`$XDG_RUNTIME_DIR/atem/cred-agent.sock`
  when set, else `agent.sock` here) and its `<socket>.lock`; `agent.lock`,
  which the one agent serving these key files holds (`flock`) for its life,
  and `agent.socket`, the socket path it records for clients.
- Cred agent memory: the unsealed device keys, `K` and its previous keys,
  and the index subkeys and scope keys it opened, on request, from the
  grant each op carries (never written to `device_keys.sealed`), each
  boxed, its maps allocated for their bound up front.
- Credential values: never cached on disk. `knowledge.db` holds plain memory
  and keeps refusing credentials. A session in the `credentials` launch mode
  holds its one credential in its worker's memory only.
- **Not implemented:** in `cred/state.json`, the highest `blob_version` seen
  and the revocation list (build step 3).

**Relay (Postgres):**
- Memory, skills, vault: existing tables, encrypted fields as `e1.…`.
  **Not implemented:** the writer's device signature (build step 3).
- `credentials`: account, `scope_hmac`, `name_hmac`, version, encrypted
  display name, ciphertext, signature.
- `cred_manifests`, `cred_directory`: signed manifests and scope directory.
- `cred_grants`: device_id, type, `scope_hmac`, kid, sealed key, signature.
- `cred_devices`: device public keys and certificates, with each
  certificate's ceremony `host_channel_pub`, `nonce_a` and `nonce_s`.
  Untrusted; a manager seals only to a device key it authenticated
  ("Writing").
- `cred_fetch_log`: device, scope, `name_hmac`, version, first and last fetch
  and a count: one entry per (device, scope, name, version) a value read
  served, kept 365 days after its last fetch; none for manifest-only or
  display-name-only reads.
- The K backups: `atem-k-backup-v2` blobs versioned by the device list
  (§R9.5). They hold `K` only, never credential keys.
- The managers' signed `atem-account-state-v2`s (Astation's; a host takes
  one only from a manager).
- **Not implemented:** the revocation list (build step 3).

## Formats

**Encoding.** Every hashed, signed, HMAC'd or associated-data input is
encoded as `enc(field, field, …)`: each field as a 4-byte big-endian length
followed by its bytes, starting with the label. This prevents field
boundaries from shifting (project `…/a/b` + name `cd` can't collide with
project `…/a/bc` + name `d`).

| Use | Format | Bound to |
|---|---|---|
| Memory / skill / vault field | `e1.<kid>.<base64(nonce ‖ ciphertext)>`, XChaCha20-Poly1305 under `K` | `"<record id>\n<field>"`; not implemented (build step 3): `enc("atem-mem-field-v1", record id, field, scope, project_hmac, version or entry number)` |
| Memory write signature (not implemented) | Ed25519, device signing key | `atem-mem-write-v1` |
| Credential value | `c1.<kid>.<base64(nonce ‖ ciphertext)>`, XChaCha20-Poly1305 under the scope key | `enc("atem-cred-v1", account, scope_hmac, kid, name_hmac, u64(version))` |
| Credential display name | same, under the scope key | `enc("atem-cred-name-v1", account, scope_hmac, kid, name_hmac, u64(version))` |
| `K` grants | HPKE RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, empty AAD | `info = enc("atem-grant-info-v2", account, device_id, device_pub, kid)`; the signed `atem-grant-v2` carries SHA-256(enc(encapped_key, ciphertext)) |
| Index and scope grants | same HPKE to the device key | `info = enc("atem-cred-grant-info-v1", account, type, device_id, device_pub, kid, scope_hmac)`; the signed `atem-cred-grant-v1` carries SHA-256(enc(encapped_key, ciphertext)) |
| Storage key to a custodian (the custody object) | same HPKE to the custodian's device-list `enc_key`, empty AAD, the raw 32-byte key | `info = enc("atem-custody-seal-v1", account_id, genesis_hash, host_id, u64(host_trust_gen), unlock_auth_pub, device_id, enc_kid, u64(epoch), storage_kid, prev_storage_kid, u64(created_at))`; the body, signed by the host's `host_channel_key` under `atem-custody-v1`, carries SHA-256(enc(enc, ct)) and `key_check = SHA-256(enc("atem-custody-key-check-v1", account_id, host_id, u64(host_trust_gen), u64(epoch), storage_kid, storage_key))` ("Unlock custody (#234)") |
| Unlock reply from a custodian | same HPKE to the request's `e_pub`, empty AAD | `info = enc("atem-unlock-info-v1", account, device_id, storage_kid, SHA-256(request statement bytes))`; the signed `atem-unlock-grant-v2` names its `signer` and carries SHA-256(enc(encapped_key, ciphertext)) |
| `device_keys.sealed` | JSON `{version: 1, device_id, storage_kid, nonce, ciphertext}`; XChaCha20-Poly1305 under the 32-byte storage key; plaintext is the device key, the device signing key and `account_keys`, per account the current kid and key and the previous keys; the payload `version` is 2 when `account_keys` is present, else 1 (the unlock-auth key lives in its own 0600 file `unlock_auth_key`) | AAD `enc("atem-device-keys-v1", device_id, storage_kid)` |
| Credential names | `HMAC-SHA256(I_name, enc(scope_hmac, ascii_lowercase(reference)))`, 32 raw bytes | — |
| Credential scopes | `HMAC-SHA256(I_scope, x)` with `x` one of `enc("global")`, `enc("host", host_id)`, `enc("project", project_id)`, `enc("repo", repo_key)` (credentials.md "Scopes and keys"); 32 raw bytes | — |
| Repos of memory, skill and vault rows | `h1.<kid>.<hex HMAC-SHA256(K, repo_key)>` | — |
| Astation signatures | P-256 ECDSA (Secure Enclave), SHA-256, carried as fixed 64-byte `r ‖ s`; CryptoKit may give a high S, so Astation normalizes to low S (`s = n − s` when `s > n/2`); atem rejects high S | the statement's encoding |
| Device, unlock-auth and recovery signatures | Ed25519, 64 bytes | the statement's encoding |
| Safety code | `base32(SHA-256(enc("atem-safety-code-v2", device_pub, device_sign_pub, unlock_auth_pub, host_channel_pub, astation_sign_pub, astation_enc_pub, recovery_sign_pub, genesis_hash, nonce_a, nonce_s)))[:12]` after commit-then-reveal; `astation_sign_pub` is the 65-byte uncompressed point (`x963Representation`; never the 64-byte `rawRepresentation`, which atem rejects) | — |
| Commitment | `SHA-256(enc("atem-verify-commit-v1", device_pub, device_sign_pub, unlock_auth_pub, host_channel_pub, nonce_a))` | — |
| Verification transcript | `SHA-256(enc("atem-verify-transcript-v1", commitment, nonce_a, nonce_s))`, carried in `atem-device-verified-v1` | — |

### Credentials formats (build step 5)

These formats have one definition, in the shared core
`atem_client::credentials` (with UniFFI and WASM exports,
`atem_client_ffi::credentials`, as `atem_client::repo` is the one definition
of the `h1.` repo hash): the host's read path, the managers' write path (Mac
and phones, through the AtemClient pin) and the Station's structural checks
all use it, so Swift and Rust can't drift. Vectors: "Test vectors (build step
5)".

**Identifiers.**
- `account`: the data account id, UTF-8, as in every statement above.
- `signer`: the device-list `device_id` of the manager whose `auth_key`
  signed (1–128 bytes of `[A-Za-z0-9._:-]`, the device list's own id
  rule). That `auth_key` must be P-256 and hold `manage` at the reading
  host's committed head: any current manager may sign.
- `device_id`: the host's `atem_device_id`, which is also its device-list
  `host_id` and the `device_id` of its `atem-device-verified-v1`.
  `device_pub`: the host's pinned X25519 device key, 32 bytes.
- `kid` (a scope key's) and `index_kid`: 8 lowercase hex characters, as
  `K`'s kid. A rotation makes a new kid; a kid is never used again for
  another key of its kind in the account.
- Credential name: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, ASCII only.
  `ascii_lowercase` maps `A`–`Z` to `a`–`z` and nothing else. A row's
  reference is a named value's name, a connection's `Service:name` or the
  list of names' `atem.names` (`credentials.md` "The two kinds").
- A scope's id (`credentials.md` "Scopes and keys"): none for `global`; a
  host's device-list `host_id`; a project's id, a lowercase UUID v4; a
  repo's key.
- Repo key: the canonical key `atem_client::repo::repo_key_of_remote` makes of
  a remote (`github.com/agora-build/dialf`; `is_repo_key`, projects.md §3),
  never empty, and only that: a `scope_hmac` is never computed over a remote
  as typed or its original-case label (`github.com/Agora-Build/DialF`), which
  the vectors' `remotes` cases show give another hmac. Managers normalize with
  the shared core too. A `local:` key is never a scope: a reader computes no
  `scope_hmac` for it, and a manager refuses to make one.
- Type of a credential grant: `index` or `scope`.

**Raw bytes inside `enc`, hex outside.** `scope_hmac`, `name_hmac`, `ct_hash`,
`name_ct_hash` and `sealed_hash` are 32 raw bytes wherever they are an `enc`
field: in statements, in HMAC inputs, in associated data and in HPKE `info`.
Outside `enc` (JSON on the Station's API, `cred/state.json`, logs and command
output) they are 64 lowercase hex characters. Why raw: every other digest and
key inside a statement is already raw and of fixed length (`sealed_hash`,
`transcript`, `device_pub`, the unlock request's hash), a reader checks for
exactly 32 bytes (no case or length variants to refuse), and `name_hmac`'s
input takes `scope_hmac` as the HMAC gave it.

**Index subkeys.**

```
I_name  = HKDF-SHA256(salt = empty, IKM = index key, info = "atem-idx-name-v1",  L = 32)
I_scope = HKDF-SHA256(salt = empty, IKM = index key, info = "atem-idx-scope-v1", L = 32)
```

An empty salt is 32 zero bytes (RFC 5869), as for the migration proof key.

**Scopes and names.**

```
scope_hmac (global)    = HMAC-SHA256(I_scope, enc("global"))
scope_hmac (a host)    = HMAC-SHA256(I_scope, enc("host", host_id))
scope_hmac (a project) = HMAC-SHA256(I_scope, enc("project", project_id))
scope_hmac (a repo)    = HMAC-SHA256(I_scope, enc("repo", repo_key))
name_hmac              = HMAC-SHA256(I_name,  enc(scope_hmac, ascii_lowercase(reference)))
```

The four scopes are `credentials.md`'s ("Scopes and keys"). The `I_scope`
input is `enc(kind)` for `global` and `enc(kind, id)` for the others. Why
the kind is a field: no id, whatever text a manager's picker accepts (it
takes typed remotes), can give another kind's hmac or the global scope's,
and no name is reserved. `name_hmac` binds the scope, so one name in two
scopes has two hmacs and the relay can't link `openai` across scopes.

**Values and display names: `c1.`.**

```
c1.<kid>.<base64(nonce ‖ ciphertext ‖ tag)>
```

XChaCha20-Poly1305 under the scope key `kid` names, with a random 24-byte
nonce; RFC 4648 standard base64 with padding, as `e1.`; the payload is at
least 24 + 1 + 16 bytes. A value's plaintext is the row's sealed value,
strict JSON of at most 65,536 bytes (`credentials.md` "The two kinds": a
named value's `{"v":1,"kind":"value","value":…}`, a connection's fields,
the list of names; a named value's `value` is at least 1 byte with no NUL,
and an empty value is never stored: deleting is the way); a display name's
is the row's reference in its own spelling. Associated data:

```
value:        enc("atem-cred-v1",      account, scope_hmac, kid, name_hmac, u64(version))
display name: enc("atem-cred-name-v1", account, scope_hmac, kid, name_hmac, u64(version))
```

`u64` is 8 bytes big-endian, as everywhere here. The display name's associated
data binds what the value's binds, under its own label, so a display name's
ciphertext can't be read as a value or moved to another row, version or key.
The row's signature covers both hashes anyway; associated data is the second
layer, as for values.

**`ct_hash`.** `ct_hash` is SHA-256 of the value's exact `c1.` text, as ASCII
bytes; `name_ct_hash` the same of the display name's `c1.` text. The Station
checks a row against its statement without decoding, and a reader hashes the
very text it received, so no two encodings of one ciphertext pass for each
other.

**Versions and counters.**
- `version`: per scope and name, from 1, up by one at every change of the
  value or the display name. A name deleted and added again starts at 1.
  A re-encryption under a new scope kid keeps it.
- A manifest's `counter`: per `scope_hmac`, up at every change of the
  manifest. A re-encryption under a new kid is a change, and so is a
  re-sign of unchanged content: there is never a second statement at a
  counter. It never restarts for a `scope_hmac`, across kid rotations and
  after the scope is removed and made again. A manifest under a
  `scope_hmac` that never appeared before starts at the counter of the
  directory that first lists it.
- The directory's `counter`: per account, from 1, up at every change of the
  directory: every write (a manifest it pins changed), a scope added or
  removed, an index-key rotation, a re-sign. It is one sequence across
  signers, and the Station's commit is a compare-and-swap on it. The
  account's first directory is committed before any grant is signed, so
  every grant's `dir_counter` is at least 1.
- Every counter (a directory's, a manifest's, a pin's manifest counter, a
  grant's `dir_counter`) is at most 2^62; above it the statement is
  malformed.
- A manager signs one statement per counter and keeps its own durable
  floor; a manager that takes over while the Station already holds
  directories signs at least 2^32 above the counters it can verify
  ("Writing").
- An index-key rotation (a new `index_kid`) renames every scope and name:
  every value and display name is encrypted again (their associated data
  binds `scope_hmac` and `name_hmac`), every row and manifest is signed
  again under the new hmacs, and every scope grant is issued again (its
  `info` binds `scope_hmac`), with a new index grant to every host. All of
  it is one commit for the whole account, in one request. The core's builder
  (`Change::NewIndexKey`) is given every scope the directory holds with every
  stored row, and refuses the commit without one of them, which would be
  lost; each row keeps its version, and beside the new index key the commit
  only deletes scopes and gives scopes new keys. The new `scope_hmac`s never
  appeared before (an `index_kid` is never reused), so their manifests start
  at the new directory's counter; the old ones are deleted in the same commit
  and never come back.

**Statements.** Each is signed with P-256 ECDSA over SHA-256 of its exact
bytes by the `signer`'s `auth_key`, carried as 64-byte `r ‖ s` with low S,
and travels as `SignedWire`.

```
atem-cred-row-v1        = enc(label, account, signer, scope_hmac, kid, name_hmac,
                              u64(version), ct_hash, name_ct_hash)
atem-cred-manifest-v1   = enc(label, account, signer, scope_hmac, kid, u64(counter), entry…)
  entry                 = enc(name_hmac, u64(version), ct_hash)
atem-scope-directory-v1 = enc(label, account, signer, u64(counter), index_kid, entry…)
  entry                 = enc(scope_hmac, u64(manifest_counter), manifest_hash, kid)
atem-cred-grant-v1      = enc(label, account, signer, type, device_id, device_pub, kid,
                              scope_hmac, u64(dir_counter), sealed_hash)
```

The directory's counter is the one freshness root: a scope's entry pins its
manifest exactly, by its counter, `manifest_hash` (SHA-256 of the manifest's
statement bytes) and the scope's current `kid`. The manifest names no
`index_kid`: its `scope_hmac` must be in the verified directory, which names
it. With the kid in the pin, whether a scope is granted at its current kid is
decided from the directory and the read's grants alone, before any manifest is
fetched ("Reading", step 4).

**Lists.** A list is one `enc` field per entry after the fixed fields, each
entry itself the `enc` of its parts, in strictly ascending order of its first
part (bytewise; the first part is always 32 bytes, so this is also the order
of the encoded entries), so no key appears twice. There is no count field:
`enc` delimits itself and the statement is signed whole. A manifest lists 0 to
1,024 entries (a scope whose credentials were all deleted lists none), a
directory 0 to 1,024 scopes (Atem's bounds, so a reader and the Station refuse
a larger statement before verifying a signature over it).

**Credential grants.** `type` `index`: `kid` is the index key's,
`scope_hmac` the empty field. `type` `scope`: `kid` is the scope key's,
`scope_hmac` 32 bytes. Each is sealed as `K` grants are (HPKE RFC 9180
base mode, the same suite, empty AAD) to the host's pinned device key; the
plaintext is the 32-byte key.

```
info        = enc("atem-cred-grant-info-v1", account, type, device_id, device_pub, kid, scope_hmac)
sealed_hash = SHA-256(enc(encapped_key, ciphertext))
```

`dir_counter` is the counter of the newest directory the signer has committed
to the Station when it signs the grant: the device's first floor. A device
reads nothing before it holds an index grant, and every grant sealed to its
device key was signed after its verification, so its first read is never older
than the directory current when it was granted. A grant committed in the same
transaction as the directory that pins its kid (a key rotation's new grants,
so no host sees that directory before its grant) may carry that directory's
own counter: the grant raises the host's floor to that counter with no hash,
and the directory at that counter is then accepted (no hash recorded yet) and
its hash recorded (`a_grant_at_its_own_directorys_counter` reads one through
the host). The Station serves such a grant only once its directory is
committed, never with an older one: a grant whose `dir_counter` is above the
directory served with it makes that directory fall below the floor (exit 6).
Credential grants are a statement of their own, not another type of `K`'s
`atem-grant-v2`, which has no room for the floor.

**What a reader refuses.** Every reader (the host, the managers, the Station's
structural checks) refuses, before using anything from it, the items below,
**in this order**: the parse, then the signer's class, then the signature,
then the account or device, then the checks across statements of "Reading".
The first check that fails decides the outcome, so when faults combine the
order decides exit 1 against exit 6 (an absent signer with a bad signature is
exit 1; a malformed statement by an absent signer is exit 6); the vectors'
combined refusals follow it.

1. **Parse.**
   - An unexpected label; fewer fields than the fixed ones; any field
     beyond them in a row or a grant.
   - A field that isn't its type: text that isn't UTF-8, an id outside the
     id rule, a kid that isn't 8 lowercase hex characters, a `u64` that
     isn't 8 bytes, an hmac, digest or `device_pub` that isn't 32 bytes, a
     `type` other than `index` and `scope`, a `scope_hmac` that doesn't fit
     the type (`K` is not a credential grant type).
   - An entry that isn't exactly its parts (3 in a manifest, 4 in a
     directory), entries out of order or repeated, more than 1,024
     entries; a `version`, a counter or a `dir_counter` of 0; a counter or
     `dir_counter` above 2^62.
2. **The signer's class** (on a host, at its committed device-list head):
   absent, exit 1; removed, demoted, a service or not P-256, exit 6.
3. **The signature:** not 64 bytes, a high S, or not verifying with the
   signer's `auth_key`.
4. **The account or device:** an `account` other than the verified data
   account; a grant whose `device_id` and `device_pub` aren't the host's
   own pinned ones.

A grant refused at any step is ignored rather than failing the read.

**The shared core's readings** (Atem's, where this text leaves a case open;
for Astation's confirmation, #236):
- A frozen device list (a fork) verifies and signs no statement:
  `list_frozen`, exit 5 ("Commands": a list held, frozen or faulted fails
  closed), judged before the signer, after the parse; as every other
  verifier of the core refuses on a frozen list.
- A signer that is in the list but not in effect (the subject of a
  `recovery_add` still pending or cancelled) is `signer_not_manager`, exit
  6, as a removed one: the list isn't behind, so it isn't `signer_unknown`.
  So is a host's id (current or removed) or the recovery key named as the
  signer: in the list, never a member.
- A grant is verified only for this host's own `device_id` and
  `device_pub`, and a key opens only from a grant so verified, with that
  device's key; the Station's check of the grants it stores for every
  host is a separate entry. The builder doesn't check that a grant's
  device is a current host: binding the device key to the host's newest
  current `add_host` before sealing is the manager's ("Writing").
- A statement is at most 256 KiB, refused before its fields are decoded
  (a full directory is about 105 KB). A floor's counter is at most 2^62
  wherever it comes from (a stored floor, a `dir_counter`, a directory).
- `ANTHROPIC_BASE_URL`'s host also passes the WHATWG host parser itself (an
  `xn--` label as UTS 46 `domain_to_ascii` takes it), and its path is RFC
  3986 `pchar` and `/` only (no `\`). A single-label name, `localhost`
  included, is a DNS name: TLS to that name is what guards the
  credential.
- A display name's `c1.` text must name the row's kid too ("Reading" step
  6: "both `c1.` texts name that kid"), checked just before
  `name_ct_hash`; the generator's read model checks the value's only. No
  vector separates them.
- A repo key that isn't one `is_repo_key` takes (a label, a remote as
  typed, an empty one, a `local:` one, one holding `@`, `:`, `?` or `#`)
  gets no `scope_hmac` (`malformed`):
  a manager can't make one and a reader computes none. The same holds for
  a host id outside the id rule and a project id that isn't a lowercase
  UUID v4.
- A manifest above the pin with no directory fetched again is the
  manifest that isn't its pin (`mismatch`, exit 6), as one still above the
  re-fetched directory's pin.
- A `c1.` text is read strictly: the prefix, a kid of 8 lowercase hex
  characters and standard base64 with padding of 41 to 65,576 bytes;
  anything else is `malformed`. A text that doesn't open, or opens outside
  its plaintext's rule, is `mismatch`.

**On the wire** (the Station's API is Astation's): a statement as
`SignedWire` (`statement`, base64 of its exact bytes; `signature`, base64 of
`r ‖ s`), a grant as `GrantWire` (`{signed, encapped_key, ciphertext}`),
every base64 there RFC 4648 standard with padding, as in steps 0–2a; an
hmac or hash as 64 lowercase hex characters; a `c1.` value as its text.
With a host's certificate the Station also carries the ceremony's
`host_channel_pub`, `nonce_a` and `nonce_s` ("Writing").

**Labels and signing.** The four statement labels (`atem-cred-row-v1`,
`atem-cred-manifest-v1`, `atem-scope-directory-v1`, `atem-cred-grant-v1`) are
registered in session-v1 §R9.1 as signing inputs over fields (`enc([label, f1,
…])`, no JSON body), each used for nothing else (the shared core's
`SignLabel`s). A manager signs them under one `SigningPurpose` for credentials
that asks a fresh confirmation every time (never a cached approval): one
confirmation covers the statements of one write (showing the scope, the names,
what changes) or of one grant (the host and the scope). The other domain
strings, `atem-cred-v1`, `atem-cred-name-v1`, `atem-cred-grant-info-v1`,
`atem-idx-name-v1` and `atem-idx-scope-v1`, are registered there too and are
never signing inputs.

### Test vectors (build step 5)

`designs/protocol/fixtures/credentials/credentials-v1.json`, written by
`scripts/gen-cred-vectors.py` (Python's standard library and the
`cryptography` package, as `scripts/check-r9-vectors.py`; no code of this
repository). `python3 -I scripts/gen-cred-vectors.py --check <file>` compares
the file with what the script makes. Before it writes anything, the script
reproduces three known answers the Rust code computed (its `self_check`): the
`e1.` field vector (`account_keys.rs`), the device certificate's RFC 6979
signature ("Test vectors" below) and the opening of a fixed seal to that
section's device key, so its XChaCha20-Poly1305, RFC 6979 and HPKE are the
ones the shared core uses. The shared core's tests reproduce every value, byte
for byte, with every refusal's class and reason
(`crates/atem-client/tests/credentials.rs`, the FFI's `tests/credentials.rs`,
and the Swift, Kotlin and JS conformance suites through the bindings). The
signer classes are judged there against a real committed device list:
`credentials/device-list-v1.json` is `inputs.device_list` signed (its genesis
by `mgr-1`; written and checked by the core's test).

The inputs and every known answer are in that file and nowhere else, as
the script writes them: `inputs` (the account, the signer and the device
with their keys, the index key, and one key and kid for each of the four
scopes), `derived` (`I_name`, `I_scope`, each scope's `I_scope` input and
`scope_hmac`), and each row's, manifest's, directory's and grant's
associated data, `c1.` texts, hashes, statement and signature beside it.

The file holds (every expectation derived by the script's reader and rules,
not typed):
- four rows of named values (two in the global scope, two in the scope of
  the repo `github.com/agora-build/dialf`), both scopes' manifests (with
  their `manifest_hash`), the directory and eight grants (index, global, the
  repo, and the repo at its next kid `4d5e6f70`; then index and global after
  each of two new index keys), each with its signature;
- `inputs.device_list`, the committed device list the signer classes are
  judged against: `mgr-1` (the P-256 manager that signs), `mgr-ed` (an
  Ed25519 manager), `viewer-1` (no `manage`), `mgr-old` (removed), `svc-1`
  (a service), and `mgr-new`, absent;
- `remotes`: four spellings of one remote (scp form, `https`, `ssh` with a
  port, user info and a trailing slash), each normalized to the repo key
  `github.com/agora-build/dialf` and the repo's `scope_hmac`; the
  label's hmac, which no reader computes; and `local:` keys, which have no
  scope;
- the name rule: valid names (`A`, `OPENAI_API_KEY`, `a.b-c_d`, `9lives`,
  64 × `x`) and refused ones (empty, `_lead`, `.env`, `-x`, 65 × `x`, `has
  space`, `café`, `a/b`, a newline);
- credentials.md's shapes, each with what a reader refuses and why:
  `scopes` (21 that are no scope, and the lookup order in six cases, with
  and without a repo and a project), `references` (named values,
  connections and the list of names: 14 that read, 17 that don't, the
  spellings that share a `name_hmac` and two that don't), `sealed_values`
  (the sealed JSON of a named value and of a connection: 12 that read, 4
  that read in another spelling of the same JSON, 54 refused, 14 refused
  for their reference or scope, the 64 KiB bound, 3 sealed rows, and a row
  whose plaintext isn't that JSON), `names_list` (2 lists that read, 44
  refused, the bounds of 1,024 entries and 256 defaults, and the lookup of
  a service alone and of a word that may be a named value), `commits`
  (21 commits by the core's commit builder, 18 of them one history, each
  with its confirmation and its size, 7 of them routine and 2 a new index
  key: alone, and with a removed host's scope deleted and a new key for
  `global`; 42 a rule refuses; a commit of exactly 15 MiB and one of 4 bytes
  more, refused; a commit's 4 grants and 4 refused; what a host then holds)
  and `holders` (who is granted which scope's key: 10 views refused, 4
  answered, and 6 device-list changes with the scopes that get a new key,
  those deleted, and whether the index key is rotated);
- 44 refusals of single statements, each validly signed (or deliberately
  not) so only the rule refuses it, with its class and effect: 27
  `malformed` (a wrong label; an extra field in a row and in a grant;
  non-UTF-8 text; an id outside the id rule; a `u64` of 4 bytes; a row of
  eight fields; manifest entries out of order or repeated, of four parts,
  at version 0; a manifest counter of 0; 1,025 entries; a directory scope
  twice, a 31-byte `scope_hmac`, an upper-case kid, a three-part directory
  entry, a directory counter of 0; an index grant naming a scope, a scope
  grant naming none, a grant of type `K`, a `dir_counter` of 0; a directory
  counter, a manifest counter, a pin's manifest counter and a `dir_counter`
  above 2^62), 4 `bad_signature` (high S, another key, 63 bytes, and a bad
  signature on a statement for another account), 8 signer classes (an
  Ed25519 manager, a member without `manage`, a removed manager, a
  service: exit 6; a signer absent from the list, with a bad signature, or
  for another account: exit 1; a grant by a removed manager: ignored) and 5
  `mismatch` (another account; a grant for another `device_id` or
  `device_pub`; a `ct_hash` over the decoded bytes; a row kid that isn't
  its value's). The combined faults follow the check order of "What a
  reader refuses" (a malformed statement by an absent signer is exit 6).
  Every grant refusal's effect is "ignored";
- 3 statements at the cap, each accepted (`at_cap`, so a shared core tests
  `>` against `>=`): a directory at exactly 2^62, a manifest at exactly
  2^62, and a grant whose `dir_counter` is exactly 2^62;
- 15 whole reads, 13 of the repo scope's `ANTHROPIC_API_KEY` and 2 of the
  global scope's `FISH_AUDIO_API_KEY`, each from this read's grants (indexes
  into `grants`), the floor, the directory (and the directory fetched again
  once, where the case says), the manifest and the row, in "Reading"'s order (step 3's index grant and step 4's grant at the
  pinned kid before any manifest): exit 0 for a fresh host's first read
  where every `dir_counter` equals the directory's counter, a read at the
  floor with identical bytes, and a manifest above the pin whose re-fetched
  directory (counter 8) pins it, and the global scope's name after each of
  the two new index keys, by a host whose floor is the directory before;
  exit 3 for a directory pinning a kid the read holds no grant for; exit 6 for a directory below the floor, another
  directory at the floor, a manifest counter below the pin, a manifest
  above the pin that the re-fetched directory still doesn't pin, a manifest
  hash other than the pin, a manifest kid other than the pin (the read
  granted at the pinned kid `4d5e6f70`), a manifest of a scope not in the
  directory, a row older than its manifest entry, and a row whose
  `scope_hmac` isn't its manifest's. Each gives the floor after it;
- one floor sequence of 9 steps (grants that raise the counter and clear
  the hash, or change nothing; directories accepted, recorded, refused
  below the floor or with other bytes at it);
- 39 `resolve_anthropic` cases and 11 `atem cred get` cases: a repo base
  URL with no key (`no_key`, never the global key); no fallback past a
  scope not granted, or granted at an old kid only (`cred_no_grant`, exit
  3); a manifest or row that doesn't come (`cred_unavailable`, exit 1);
  key validity (a space, non-ASCII, 4,097 bytes); base URL validity (http,
  user info, a query, a fragment, not absolute, an unclosed IPv6 bracket, a
  bracketed IPv6 literal, an IPv4 literal, the WHATWG IPv4 forms
  `0x7f000001`, `0x7f.0x0.0x0.0x1`, `0x` and `0177.0.0.1`, a hyphen as the
  host, an empty label, a trailing dot, a port with a leading zero, port 0;
  an all-digit middle label, `https://api.123.example.com/v1`, and a name
  with a port and a path pass);
  both kinds in one scope; no index grant; a `local:` key reads global
  only; names matched case-insensitively;
- 17 `resolve_openai` cases (Codex's `credentials` launch: `OPENAI_API_KEY`
  sent as a bearer token, `OPENAI_BASE_URL` with its `/v1`,
  `https://api.openai.com/v1` without one): the same scope rules and refusals (a base URL alone, no
  fallback, a manifest or row that doesn't come, key and base URL validity,
  no index grant, a `local:` key, names matched case-insensitively), and an
  Anthropic key in a scope counting for nothing (passed over, or `no_key`
  when no scope holds an OpenAI key).

The seals are randomized in use; the vectors' ephemeral keys are
`DeriveKeyPair(ikm_e)` (RFC 9180 §7.1.3), what the `hpke` crate does with
the first 32 bytes its RNG gives, so a Rust test reproduces them with an RNG
that yields `ikm_e`. The signatures are RFC 6979, so the `p256` crate
reproduces them byte for byte; CryptoKit's are randomized, so Swift checks
that they verify.

## Wire messages (build steps 0–1)

All are `{"type": …, "data": {…}}` on the Astation WebSocket;
binary values are base64. `SignedWire` is `{statement, signature}`.

| Type | Direction | Data |
|---|---|---|
| `verifyCommit` | atem → Astation | `device_id` (this atem's `atem_id`, which Astation checks against the id the connection authenticated as), `commitment`, `host_trust_gen` (atem-session-v1.md §R9.2 "Pairing") |
| `verifyKeys` | Astation → atem | `sign_pub` (65-byte uncompressed SEC1 point, CryptoKit `x963Representation`), `enc_pub`, `recovery_sign_pub`, `nonce`; `genesis_hash` (§R9.2), `account_id` (host-work-v1 §11.5) |
| `verifyReveal` | atem → Astation | `device_pub`, `device_sign_pub`, `unlock_auth_pub`, `host_channel_pub`, `nonce`; `host_enc_key` (host-work-v1 §11.5); `machine` (credentials.md, "The machine proof") |
| `deviceVerified` | Astation → atem | `device_verified: SignedWire`, `account_state` (optional, an `atem-account-state-v2`), `grants` (`atem-grant-v2`s, each `{grant: SignedWire, encapped_key, ciphertext}`: "K rotation v2 (#234)", "`deviceVerified`"), `membership` (the device list: §R9.2) |
| `verifyAbort` | either | `reason` |

### Test vectors

`src/memory/kat_tests.rs` checks these on every `cargo test`; Astation's
Swift must reproduce them byte for byte. All values are hex unless quoted.

Inputs:

| Input | Value |
|---|---|
| device key (X25519 secret) | 32 × `11` |
| device signing key (Ed25519 seed) | 32 × `22` |
| unlock-auth key (Ed25519 seed) | 32 × `33` |
| `nonce_a` | 32 × `44` |
| Astation signing key (P-256 scalar) | 32 × `55` |
| Astation encryption key (X25519 secret) | 32 × `66` |
| recovery signing key (Ed25519 seed) | 32 × `77` |
| `nonce_s` | 32 × `88` |
| `host_channel_key` (Ed25519 seed, r9) | 32 × `aa` |
| `genesis_hash` (r9) | 32 × `bb` |
| account, device_id | `"acct-1"`, `"dev-1"` |
| device certificate | sign_gen 1, epoch 1, transcript below |

Derived public keys:

| Key | Value |
|---|---|
| `device_pub` | `7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13` |
| `device_sign_pub` | `a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0` |
| `unlock_auth_pub` | `17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce` |
| `sign_pub` (x963, 65 bytes) | `0457e977f6db7e33c3fe7acf2842ed987009caf56d458682fca447b7d3d762ab34c5ab3770ba573bdff5414065640ffb5b346dfa84dec4db4d68e5f59cc471c2ec` |
| `enc_pub` | `219e4d800da968d2a5fcb009c784f4746c7138edb9ee4844b739e830b05cf424` |
| `recovery_sign_pub` | `c853ad0f0cd2b619aea92ceec4fd56a24d6499d584ce79257e45cfd8139b60a7` |
| `host_channel_pub` (r9) | `e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58` |

Outputs:

| Value | Result |
|---|---|
| `enc("atem", "", 01 02)` | `000000046174656d00000000000000020102` |
| commitment | `44c67e878ff3ab25acc7f0b84ad08b3e0ca107aba9fe3ce98d351c48f31661c4` |
| safety code | `UVCK-F5EV-JFQ7` |
| transcript | `8e38877976a0c0ca63cfbb24ffa209178b2eb2f290de41544279d38305fe8007` |
| `atem-device-verified-v1` | `000000176174656d2d6465766963652d76657269666965642d763100000006616363742d31000000080000000000000001000000056465762d31000000207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f1300000020a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f00000002017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce000000208e38877976a0c0ca63cfbb24ffa209178b2eb2f290de41544279d38305fe8007000000080000000000000001` |
| certificate signature (`r ‖ s`) | `d6cc6dec219c3365efa911d66e3ce76dcc716e6f505559e326902864b521e20b33ef21d4b1bedd5ebd014fe8c4a079b500e5d444be043890cdb5c024c49b5ab9` |

The signature is RFC 6979 (deterministic); CryptoKit's signatures are
randomized, so Swift checks that they verify against `sign_pub` rather
than comparing bytes. Everything else must match exactly. The known answers
of `K`'s states and grants are `protocol/fixtures/keys/keys-v1.json`.

## Wire messages (build step 2a)

The same envelope as steps 0–1 (`{"type": …, "data": {…}}`, snake_case fields,
base64 binary; `SignedWire` is `{statement, signature}`). atem sends
`unlockRequest` to the paired Astation only when it is an unlock custodian at
the committed head, and takes its grants and denials as any custodian's; the
same requests and grants also travel over r9 (`unlock_get`, `unlock_answer`:
"Unlock custody (#234)"). Astation answers on the connection the request came
in on.

| Type | Direction | Data |
|---|---|---|
| `unlockRequest` | atem → Astation | `request` (the `atem-unlock-request-v1` statement bytes), `signature` (Ed25519 by the unlock-auth key, 64 bytes), `unlock_id` (required), `ask` (required; as `unlock_pending`'s) |
| `unlockGrant` | Astation → atem | `grant: SignedWire` (`atem-unlock-grant-v2`), `encapped_key`, `ciphertext` (the storage key sealed to the request's `e_pub`) |
| `unlockDenied` | Astation → atem | `reason`, optional `revoked` (true when the user chose Deny and revoke), `code`, `held`, `unlock_id` |

`unlockDenied` is unsigned. That costs only liveness (a relay that can forge
one can as well drop every reply): it unlocks nothing by itself, and only
`owner_denied` ends an unlock. atem skips any `unlockGrant` that doesn't
verify against a request of the unlock in flight (a stale or replayed reply)
and keeps waiting, up to 300 s. It strips control, bidi and invisible format
characters from `reason` and shows at most 200 characters. An `unlockDenied`
with `revoked: true` (the flag only) is recorded in `cred/state.json`; `atem
status` shows it ("revoked by <id>" for the paired Astation) and `atem pair`
refuses; `atem unpair` with the agent locked renames the old key files to
`<name>.revoked-<stamp>` and forgets every pin of them, and the next `atem
pair` verifies with new keys. The signal is unsigned too, but acting on it
only renames old files aside and re-verifies with a fresh safety code, so a
forged "revoked" can cost a re-pair but never keys or trust.

### Reset (start over)

If this device's keys can't be unlocked (the sealed file or
`unlock_auth_key` is damaged or missing, or no custodian holds the storage
key), `atem status` and `atem cred unlock` print (`cred_agent::RESET`):

> To set this device up again: run `atem unpair`, then `atem pair`. The new
> pairing draws fresh device keys and sets these key files aside as
> <name>.retired-<stamp> (keep them a while: they hold older memory keys,
> which older data may need); Astation grants the current memory key again.

Pairing again is the whole reset: nothing in `~/.config/atem/cred` is moved by
hand. Custodians and the Station take only the host's newest generation, so
nothing sealed under the old keys is released again. The `custody_floor`
stays: it counts only in its own generation, and the new pairing starts a
newer one. Synced data stays on the relay; `K` arrives again with the new
verification.

Key files are never deleted as routine recovery: a pairing sets them aside
(all but a plain `device_keys`, which it deletes).

### Test vectors (step 2a)

`src/memory/kat_tests.rs` checks these too. Inputs are the step 0–1 inputs
plus: X25519 secret `E` = 32 × `aa`, unlock nonce = 32 × `bb`, boot_id
`"boot-1"`, ticket `""`, time 1760000000, storage_kid `"0a1b2c3d"`, storage
key = 32 × `ee`. Ed25519 signatures are deterministic, so atem's must match.
The HPKE seal came from a seeded RNG; Swift opens it rather than reproducing
it. The known answers of `atem-unlock-grant-v2` are
`protocol/fixtures/custody/custody-v1.json`.

| Value | Result |
|---|---|
| `E_pub` | `14ca9e4d387bccf35746e0407daaacc6b28a4f8445ef5a5158894db983e24070` |
| `atem-unlock-request-v1` | `000000166174656d2d756e6c6f636b2d726571756573742d763100000006616363742d31000000056465762d3100000006626f6f742d31000000000000002014ca9e4d387bccf35746e0407daaacc6b28a4f8445ef5a5158894db983e2407000000020bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb000000080000000068e77800000000083061316232633364` |
| SHA-256(request) | `1301ff47099849bf273dbf5b62df77365f305991efd763d2621b35670db65b9d` |
| request signature (unlock-auth key) | `e82afd604b8697c54433e33fc7f2f1cf168ad248e0c620edb2c2e470d7908a2cf71362934c8c33f2c9449f27f52d4de6076ad7e2fa16fa87c274192ca3b58008` |
| unlock `info` | `000000136174656d2d756e6c6f636b2d696e666f2d763100000006616363742d31000000056465762d31000000083061316232633364000000201301ff47099849bf273dbf5b62df77365f305991efd763d2621b35670db65b9d` |
| sealed-file AAD | `000000136174656d2d6465766963652d6b6579732d7631000000056465762d31000000083061316232633364` |

A fixed seal atem must open: the storage key (32 × `ee`) sealed to
`E_pub` with the unlock `info` above; atem opens it with `E`.

| Value | Result |
|---|---|
| `encapped_key` | `8e5c2c633c06326dfba94d9a717724ca1542bd07e800b99e1f12dd9efb95c341` |
| `ciphertext` | `4eccc2f528b4d5cf884cd9049545cb96d804ddca7c2e943fe101ced564bff96d8a7150a4fdfa3fad8b11d9697da64109` |
| `sealed_hash` | `5222490f82b684dbfb043d64c9d213e4e4c38b048d083744f78437455a165be5` |

## Build steps

This document and the code's comments name parts of the design by the step they were
built in:

| Step | What |
|---|---|
| 0, 1 | Verification: fresh keys, the safety code, the signed device certificate, signed grants |
| 2a, 2b | Sealed device keys and the cred agent; `K` behind it |
| 3 (not implemented) | Device-signed memory writes, bound associated data, the revocation list |
| 4 | The Recovery Kit |
| 5 | Credentials: the formats, the host's reads, the `credentials` launch mode |
| 6 | Astation's Credentials and Devices pages (Astation's) |
| 7 | Automatic unlock |
| 8 (not implemented) | `atem cred add` |
