# Credentials: give an agent what it needs

You keep credentials in Astation. The agents on your paired machines find them by
name and use them with `atem cred`. This guide says what you do and what the agent
types. How it works inside is in the [credentials design](../designs/credentials.md).

There are two kinds:

- A **named value**, such as `NPM_TOKEN`.
- A **connection** to a service, written `Service:name`, such as `Agora:prod`. It
  holds a public part (an App ID or an address) and a secret part, which Atem never
  gives to an agent.

Each credential belongs to one or more places: a repo, a project, a host, or every
host. A named value has exactly one.

## 1. Pair the machine

```sh
atem pair
atem status
```

Approve the pairing in Astation, compare the safety code on both sides, and type
`y` in the terminal. The `Verification:` line of `atem status` then says
`verified`. Being connected isn't enough.

## 2. Add the credential in Astation

Add, change and delete credentials in Astation's Credentials page. Atem can't do
it. You choose where each one belongs, and you may give it a description. Every
paired machine can read the names and descriptions, so put no secret in them. A
connection reaches your machines only when you tick it there.

## 3. The agent finds and uses it

```sh
atem cred list                            # every name, where it is, whether it works here
atem cred list Agora                      # one name, or one service
atem cred run NPM_TOKEN -- npm publish    # a command with it, for that command only
atem cred get NPM_TOKEN                   # print the value
atem cred get Agora:prod                  # print an Agora connection's App ID
```

Prefer `cred run`: the agent doesn't see the value. If the command prints it, the
session shows `[NPM_TOKEN hidden by Atem]`.

Atem looks in the repo first, then the project, then this host, then every host,
from the folder the command runs in. In a terminal, `cred get` and `cred list`
take `--repo <remote>`, `--project <address>` or `--global` to look from somewhere
else.

### What the command gets

| You name | The command gets |
|---|---|
| A named value | A variable of that name |
| An Agora connection | `AGORA_APP_ID`. `atem token` and `atem serv` in the command use that connection |
| Another connection, such as `Fish Audio:demo` | `FISH_AUDIO_BASE_URL` and `FISH_AUDIO_API_KEY`: an address on this machine and a temporary token. Atem forwards each call with the real key. Both stop working when the command ends |

You can name several: `atem cred run OPENAI_API_KEY SENTRY_DSN -- ./deploy.sh`. If
one can't be used, the command doesn't start.

An env file can name credentials too. Atem fills them in for the command and never
writes to the file:

```sh
# app.env
API_KEY=credential:OPENAI_API_KEY
PORT=8080
```

```sh
atem cred run --env-file app.env -- npm start
```

### One name for a service

`Agora` alone means the default Agora connection. Set it in Astation, or on this
machine:

```sh
atem cred default Agora                   # the choices, and the one in use
atem cred default Agora:prod
atem cred default Agora --clear
```

Typed by an agent, it counts for that session only. Typed by you, it counts for the
folder's project on this machine, or for the whole machine when the folder has no
project.

## 4. The agent asks for one it can't use

```sh
atem cred request PROD_KEY --why "Run the release"
```

The request appears in Astation on your Mac and phones. Allow it for that session,
its repo, its project, the host or every host, or deny it. The agent gets the answer
as a line in its session: `PROD_KEY: approved for this session`, or
`PROD_KEY: denied`. After a denial it can't ask for that one again in the same
session. A request ends after 24 hours, or with its session.

You can also ask from the `atem` screen: open **Credentials** and press Enter on one
that doesn't work here.

## Unlock and lock

A machine uses credentials only while its keys are unlocked. The names stay
readable while it is locked.

- **After a restart**, a manager's open Astation app unlocks the machine without
  asking, when it is on the same network as at its last unlock and proves that it is
  the same machine. Otherwise the app asks you. You can switch this off for a host in
  Astation.
- **`atem cred unlock`** asks you in Astation. Any manager device can approve, a
  phone too. Typed by an agent, it unlocks for that session only.
- **`atem cred lock`** locks the machine. It stays locked, also after a restart,
  until you approve an unlock. You can also lock a host from Astation.

`atem status` says whether the keys are unlocked, and since when and why they are
locked.

## Agora projects

An Agora project is a connection named `Agora:<name>`, with its App ID and
certificate. `atem token`, `atem serv rtc` and `atem serv convo` sign tokens with
it, and the agent gets the token, never the certificate. Each command prints which
project it used.

- `AGORA_APP_ID` and `AGORA_APP_CERTIFICATE`, set together, are used as they are.
  This works without pairing.
- `AGORA_APP_ID` alone picks the connection with that App ID.
- With neither, `atem token` and `atem serv rtc` use the default Agora connection.
  `atem serv convo` uses the one `[atem] app_id` in `convo.toml` names.

Other keys in `convo.toml` can be `credential:NAME` or `credential:Service:name` in
place of the key itself. Atem reads them when it starts a voice agent and sends them
only in the request that starts it.

## When it doesn't work

`atem cred get` and `atem cred run` say why, and exit with:

| Exit | Meaning | What to do |
|---|---|---|
| 1 | Something else, such as no connection to Station | Read the message |
| 2 | `No such credential` | Check the name with `atem cred list` |
| 3 | `No access here`, or `Denied` | `atem cred request`, or change where it belongs in Astation |
| 4 | `Locked` | Approve the unlock in Astation, or run `atem cred unlock` |
| 5 | `Not paired` | `atem pair` |
| 6 | What Station sent failed a check | Don't use it. Look at the credential in Astation |

Once the command of `cred run` has started, the exit code is the command's own.

Don't put a value in memory, skills or vaults. Save the credential's name there.
