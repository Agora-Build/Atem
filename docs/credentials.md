# Pairing, Device Keys and Credentials

Atem can run on Linux or another Mac while Astation runs on your Mac. Pairing
provides an authenticated connection; device verification establishes trust
for keys and encryption. The credentials you save in Astation, your Agora
projects among them, are then usable on the paired machine.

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

For a source build, replace `atem` in this guide with the path to that
binary, for example `./target/release/atem`; building alone does not replace an
older global npm installation. An older unlocked cred agent can also continue
running after the CLI has been updated; see the upgrade steps below.

## Pair from another machine

1. Run a current, provisioned Astation build on your Mac, iPhone or Android
   phone. Sign in and check that its account/relay connection is available.
   For a remote machine use the identity relay; a configured direct LAN
   endpoint is also supported.
2. On the Atem machine, run `atem pair`.
3. Approve pairing in Astation. Compare the complete safety code on both
   devices. Type `y` in Atem if it matches, and approve on your Astation
   device (the manager approving the pairing). Either side can finish first.
   Keep the pairing command open until it reports device verification.
4. If Astation asks you to save a recovery kit, save the complete kit and
   confirm. The pairing draws fresh device keys, then waits up to a minute
   for the runtime's first custody rotation, which seals this device's
   storage key to its custodians (see below): it reports `Custody complete`,
   or `Custody pending` with what it waits for. Either way the pairing
   succeeded; run `atem status`.

The status must say the device is verified. **Connected** or **Paired with
Astation** alone confirms neither device verification nor cred-agent unlock.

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

Lock wipes keys from memory and stops the agent. The host then stays locked,
also after a restart, until you approve an unlock for the whole host: `atem
cred unlock` in a terminal, or from a manager's app. In an agent's session the
same command unlocks for that session only. A host locked before its first
custody rotation has no custodian that could unlock it: `atem cred lock` says
so, and only a new pairing opens it. A manager's app can lock it
too, for one that is offline as soon as it is back. `atem status` says since
when it is locked and why. Unlock starts the current
agent and requests a custodian's fresh approval. An older locked agent is replaced
automatically; an older unlocked agent is retained until you perform these
steps. A host paired before unlock custody doesn't do
this: its unlock refuses, and `atem status` says only to pair again (see
"Hosts paired before unlock custody" above).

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

## Read credentials

Astation's Credentials editor adds, updates, copies and deletes credentials,
approved on your Astation device. A host reads them (design:
[credentials.md](../designs/credentials.md)):

```sh
atem cred list                       # every credential: where it is, whether it works here
atem cred list Agora                 # one name's, or one service's
atem cred get OPENAI_API_KEY         # its value
atem cred get Agora:prod             # an Agora connection's App ID
atem cred run NPM_TOKEN -- npm publish    # a command with it, for that command only
atem cred default Agora:prod         # what "Agora" alone means here
atem cred default Agora              # the choices, and the default in force
atem cred default Agora --clear
atem cred request PROD_KEY --why "Run the release"    # ask for one that doesn't work here
```

A credential is for one repo, one project, one host or every host.
`atem cred get` looks for it in that order, from where it runs: a session's
own repo and project, or the current folder's. The repo counts when this
host is in a project that holds it. From a terminal outside any session,
`--repo <remote>` and `--project <address>` look from another repo or
project, and `--global` only among every host's credentials.

A service alone means its default, the closest one: the session's, this
project's on this host, the project's in Astation, this host's, then
everyone's in Astation. With no default it means the service's only
credential; with several, `atem cred get` names them and stops. `atem cred
default` sets one for the session an agent runs in, for the folder's project
on this host, or for this host in a folder with no project.

`atem cred get` prints the value alone on stdout (exactly: a newline
follows it only on a terminal, so `> file` gets its very bytes). Its exit
code says what happened:

| Exit | |
|---|---|
| 0 | Found |
| 1 | Anything else: the Station can't be reached or refuses, a service has no default here, the repos of one of this host's projects aren't read yet, Atem's runtime can't be started |
| 2 | `No such credential`: not in the account's list |
| 3 | `No access here`: it is for other repos, projects or hosts (named), or a scope on the way to it has a key this host hasn't been given. `Denied`: you denied this session's request for it |
| 4 | `Locked`: it asked for the unlock and got none. An agent session asks for itself alone, `atem cred unlock` in it included, and not again once you denied it; a script outside a session doesn't ask |
| 5 | `Not paired`: or not verified, or no usable device list |
| 6 | A check of what the Station sent failed |

`atem cred list`, `atem cred default` and `atem cred request` still work while
this host is locked or the Station can't be reached: they use the list as this
host last read it, and say so. That copy (names, services and descriptions, no value) and
the defaults set here are plain files under `~/.config/atem/cred/`, removed by
`atem unpair`.

### Ask for a credential

An agent that needs a listed credential it can't use runs `atem cred request
NAME --why "…"`. The request goes to your Mac and phones, end-to-end
encrypted: the Station sees neither the name nor the reason. You approve it
there for that session, its repo, its project, the host or every host, or deny
it, and the agent gets the answer as one line in its session. After a denial
`atem cred get` says `Denied` in that session, and it can't ask for that
credential again. A request ends after 24 hours, or with its session.

`NAME` can be a credential, a service or an Agora App ID: it asks for the
credential `atem cred get NAME` would look for. The command prints the
request's id.

### Run a command with credentials

```sh
atem cred run OPENAI_API_KEY SENTRY_DSN -- ./deploy.sh
atem cred run Agora:prod -- atem token rtc create --channel test
atem cred run "Fish Audio:demo" -- ./voice-test.sh
atem cred run --env-file app.env -- npm start
```

| Named | The command gets |
|---|---|
| A value | An environment variable of that name |
| An Agora connection | `AGORA_APP_ID`: `atem token` and `atem serv` inside the command use that connection. In a terminal that holds in folders of the same project. Its certificate isn't given |
| A connection with a base URL | `<SERVICE>_BASE_URL` and `<SERVICE>_API_KEY` (`Fish Audio` gives `FISH_AUDIO_BASE_URL`, `11Labs` gives `_11LABS_BASE_URL`): a local address and a temporary token. Atem forwards each call to the service with the real key, and both end with the command |

An env file holds `VAR=credential:NAME` (or `credential:Service:name`,
`credential:Service`) lines, which Atem fills in for the command, and any
others, which go through as they are. Atem never writes to the file. Use one
too for a credential whose name isn't a valid variable name.

If one name can't be used the command doesn't start: Atem says which, and
exits with that name's code from the table above. On a locked host it asks for
the unlock as `atem cred get` does, and starts only once it is granted. Otherwise the exit code is
the command's own.

In an agent's session, a value the command prints is shown as `[NAME hidden by
Atem]`. There, a program the command leaves running can't write its output any
more once the command has ended, and most programs then stop: put the `&` after
`atem cred run …` itself, or send that program's output to a file.

### When the Station refuses

A Station that refuses is exit 1 with its words: `403 forbidden (this session
names no host yet)` until Astation binds the pairing's session to this host
(when a manager's app next connects), a rate limit (`429`), or `503` (a read
again clears it). **Not implemented:** `atem cred add`. Memory and skills must
contain credential names only; the shared-notes vault is separate from this
credential store.

## Agora projects

An Agora project is a connection in Astation: `Agora:<name>`, with its App ID
and its certificate. `atem token`, `atem serv rtc` and `atem serv convo` sign
with it:

- `AGORA_APP_ID` with `AGORA_APP_CERTIFICATE` in the environment is used as it
  is, on any machine, paired or not.
- `AGORA_APP_ID` alone means the connection with that App ID, among those you
  can use here.
- Otherwise it is the default Agora connection, as `atem cred default Agora`
  shows it. `atem serv convo` uses the one its `convo.toml` names in `[atem]
  app_id`, and stops when the file names none.

Each command prints which one it used on stderr, and `atem status` and `atem
config show` name the default. The certificate stays in the cred agent, which
signs every token: a locked device signs none, and a connection saved without
a certificate can't sign (`Agora:prod has no certificate`).

`convo.toml` may name a credential wherever it takes a text:
`credential:NAME`, `credential:Service:name` or `credential:Service`. A named
value gives its value, an Agora connection its App ID, another connection its
`api_key`. Atem reads them when a voice agent starts, for the start request
only. One that can't be used stops the start with the exit code above
(`--background`), or with its message on the page.

See the [Astation credentials guide](https://github.com/Agora-Build/Astation/blob/main/docs/credentials.md).
