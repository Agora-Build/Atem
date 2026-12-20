# Pairing, Device Keys and Project Suggestions

Atem can run on Linux or another Mac while Astation runs on your Mac. Pairing
provides an authenticated connection and account sign-in; device verification
establishes trust for keys, encryption and encrypted project reports. API keys
saved in Astation's Credentials editor are a separate local Keychain store.

## Use a current build

Install a published release with `npm install -g @agora-build/atem`, or use the
[installer and source build instructions](../README.md#install). The npm wrapper
downloads the binary matching its package version. Merging code or README
changes into GitHub `main` does not publish a new npm package or update the
README displayed on npmjs.com; those changes ship with a subsequent release.

Check the binary you are actually running:

```sh
atem --version
atem cred --help
```

If `cred projects` is missing, use a release that includes it or build current
`main`. For a source build, replace `atem` in this guide with the path to that
binary, for example `./target/release/atem`; building alone does not replace an
older global npm installation. An older unlocked cred agent can also continue
running after the CLI has been updated; see the upgrade steps below.

## Pair from another machine

1. Run a current, provisioned Astation build on your Mac. Sign in and check
   that its account/relay connection is available. For a remote machine use
   the identity relay; a configured direct LAN endpoint is also supported.
2. On the Atem machine, run `atem pair`. Use `atem pair --save` if you want the
   shared sign-in credentials to remain usable when Astation disconnects.
   This preference does not unlock device keys indefinitely.
3. Approve pairing in Astation. Compare the complete safety code on both
   machines. Type `y` in Atem if it matches; on the Mac click **Codes Match**,
   then use Touch ID in the same window. Either side can finish first. Keep
   the pairing command open until it reports device verification.
4. If Astation asks you to save a recovery kit, save the complete kit and
   confirm. The pairing draws fresh device keys, then waits up to a minute
   for the runtime's first custody rotation, which seals this device's
   storage key to its custodians (see below): it reports `Custody complete`,
   or `Custody pending` with what it waits for. Either way the pairing
   succeeded; run `atem status`.

The status must say the device is verified. **Connected** or **Paired with
Astation** alone confirms neither device verification nor cred-agent unlock.
Without saved credentials, shared sign-in has a five-minute grace period
after disconnection. Saving credentials does not provide offline access to
the relay or remove a custodian's approval required to unlock sealed device
keys.

### Hosts paired before unlock custody

Unlock custody replaced the home Astation that held each host's storage key,
with no migration: a host paired before it must pair again. `atem status`
says:

```
Custody:        not set up on this host (paired before custody): let running work finish, then `atem unpair`, then `atem pair`
```

`atem cred unlock` refuses with the same words. Let running work finish,
then run `atem unpair`, then `atem pair`. The new
pairing draws fresh device keys (the old key files are set aside as
`<name>.retired-<stamp>`), Astation grants the account key again, so no
memory, skill or vault data is lost, and the first custody rotation seals
the new storage key to your custodians. It needs Astation builds with
unlock custody on your Mac and phones.

## Unlock and upgrade the cred agent

```sh
atem status
atem cred unlock
```

This device's storage key is held by its custodians: every current manager
of the account's device list with a P-256 key (the Mac, iPhone and Android
apps alike), each holding a copy sealed to it through your Station. Atem's
runtime writes those copies after every unlock, when the custodians change,
and once a day; the `Custody:` line of `atem status` shows who holds it, a
rotation under way and what it waits for. Unlock approval happens on a
custodian, not on the remote Linux machine: `atem cred unlock` asks every
custodian at once and the first approval releases the key. Keep the unlock
command open while you approve; the approval wait is bounded to five
minutes. The background cred agent holds the unlocked device and account
keys, so later CLI commands can exit normally.

A status marked **started by another atem build** means the unlocked agent
runs a different executable: an older install, or another copy such as a
development build next to the npm one. With the atem you want to use, run:

```sh
atem cred lock
atem cred unlock
atem status
```

Lock wipes keys from memory and stops the agent. Unlock starts the current
agent and requests a custodian's fresh approval. An older locked agent is replaced
automatically; an older unlocked agent is retained until you perform these
steps. Reports from an older agent may omit original-case labels or lack
project discovery entirely. A host paired before unlock custody doesn't do
this: its unlock refuses, and `atem status` says only to pair again (see
"Hosts paired before unlock custody" above).

## Add a Git project to Astation's picker

Run inside the repository with the verified device unlocked:

```sh
atem cred projects
```

An unlocked atem also reports on its own: `atem runtime`, which holds the
Astation link, reports after each authenticated connection, when Astation asks
and right after `atem cred unlock`. The runtime runs in your home directory, so
those reports carry the remembered project names only; run `atem cred projects`
inside a repository to add that repository.

Open Settings > Credentials on the Mac, add a credential, select **Use project
scope**, and choose the reported project. Refresh the list if needed. You can
also enter another Git remote manually; no connected Atem is needed for that.

For `git@github.com:Agora-Build/Atem.git`, the displayed and saved scope is
`github.com/Agora-Build/Atem`. Its identity is `github.com/agora-build/atem`:
case variants share one scope and are deduplicated. URL credentials, protocol
prefixes and `.git` are removed from display labels. Previously stored
lowercase spellings stay lowercase until a remote or manual entry supplies
the original spelling; clients do not invent capitalization.

Projects come from the current Git remote and account-specific remembered
names. Filesystem paths and Agora App projects are not Git credential scopes.
Reports are signed by the verified device and encrypted to Astation even
when memory encryption is off. They can finish processing after Atem exits.
The picker caches accepted reports until Astation quits; saved scopes survive
relaunch. A suggestion does not grant access to a credential value.

## Complete an encryption migration

Astation controls the account's signed encryption state in Settings >
Security > End-to-End Encryption. When it displays **Turning on** or
**Turning off**, run this with a current, verified Atem build:

```sh
atem cred unlock
```

This also reconnects an already unlocked device to complete a pending
migration. `atem sync` alone does not contact Astation to finish the
transition. Let the command finish; if it is interrupted, run it again.
Astation commits a verified completion durably and supports retries, so the
CLI does not need to remain online after its completion message is accepted.

Field counts are progress information. For example, zero plaintext and zero
obsolete fields can still appear beside **Turning on** until Astation accepts
the authenticated completion. Confirm the final **On** or **Off** state in
Astation rather than relying on the counts or the CLI's connection status.

With encryption on, memory/skill/vault content is encrypted before reaching
the relay and project identities become keyed hashes. The relay still sees
routing identifiers and metadata, including timestamps and ciphertext sizes;
it cannot authorize a device or choose the encryption mode. Migration cannot
prove that a server erased old plaintext backups. Turning encryption off
migrates shared content to plaintext. The local `knowledge.db` remains
plaintext with mode 0600, and Astation's local credential Keychain is unchanged
by account-data encryption. See the [encryption design](../designs/e2e-encryption.md).

## Current availability

`atem status` and `atem cred unlock`, `lock` and `projects` are implemented.
`atem cred get NAME` and `atem cred list` are implemented (design:
[e2e-encryption.md](../designs/e2e-encryption.md), "Credentials", "Reading"
and "Commands"). They read from the Station your host is paired through
(`/api/cred/v1`, agreed with Astation), over HTTPS, with the pairing's
session:

```sh
atem cred get OPENAI_API_KEY                 # the current project's value, else global
atem cred get OPENAI_API_KEY --project dialf # another project (its key, remote or short name)
atem cred get OPENAI_API_KEY --global        # global only
atem cred list [--all]                       # names, scopes and versions, never values
```

`atem cred get` prints the value alone on stdout (exactly: a newline
follows it only on a terminal, so `> file` gets its very bytes); its exit
code says what happened: 0 found, 2 not found, 3 this device has no grant for a scope it
reaches (it never falls back to global then), 4 the keys are locked (from a
terminal outside an agent session it asks for the unlock first), 5 the host
isn't paired, verified or has no usable device list, 6 an integrity failure,
1 anything else (the Station unreachable or refusing, say). Until a manager
has saved credentials in Astation's Credentials editor the Station holds
none, and a read exits 3 ("no credentials grant yet"). A Station that
refuses is exit 1 with its words: `403 forbidden (this session names no host
yet)` until Astation binds the pairing's session to this host (when a
manager's app next connects), a rate limit (`429`), or `503` (a read again
clears it). **Not implemented:**
`atem cred add` and the `credentials` launch mode. Use Astation's editor on the
Mac to add, update, copy or delete values with Touch ID. Memory and skills must
contain credential names only; the shared-notes vault is separate from this
credential store.

See the [Astation credentials guide](https://github.com/Agora-Build/Astation/blob/main/docs/credentials.md)
and [encrypted reporting protocol](credential-project-reporting.md).
