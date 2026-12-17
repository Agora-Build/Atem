# Atem Identity (`instance_id`, `atem_id`, `display_name`)

Status: implemented. `atem_id` ASCII only and `display_name`: owner
decision 2026-12-16.
Owner: Brent G

## Goal

Give every atem install a **stable, unique identity** that the relay can use to
tell multiple atems apart in a room, that the signed device list can name
(`atem_device_id`), and that higher-level features (the vault's
`writer_list`, see [[vault]]) can use as a durable client id; and a
**name people recognize**, in any script.

## Three identifiers

| Id | Form | Purpose | Persisted |
|----|------|---------|-----------|
| `instance_id` | UUID v4 (e.g. `550e8400-e29b-41d4-a716-446655440000`) | canonical unique identity; the value `atem_id` is derived from; the vault client id | `config.toml` |
| `atem_id` | `<host>[-<filler>]-<suffix:8>`, ASCII only (e.g. `mbp-e29b41d4a-550e8400`) | the relay room id, and the host's `atem_device_id` (`host_id`) in the signed device list | `config.toml` |
| `display_name` | 1–64 characters, any script (e.g. `私のパソコン 🚀`) | what people call the host, for Astation's apps to show beside the `atem_id` (Atem's proposal) | `config.toml` (optional) |

`instance_id` and `atem_id` are generated once and frozen, so they survive
restarts. `atem_id` is also frozen against hostname changes (it's stored,
not recomputed each connect).

### `instance_id`

- `AtemConfig::ensure_instance_id()` — returns the stored UUID, or mints one
  (`uuid::Uuid::new_v4()`) and merges it into `config.toml`. Best-effort: if the
  file can't be written, a fresh id is still returned so connecting isn't blocked
  (it just won't be stable until a write succeeds).
- This is the **canonical** identity. The vault uses it directly as `client_id`
  (the `writer_list` key) — see [[vault]].

### `atem_id`: ASCII only (owner decision 2026-12-16)

`atem_id` is the relay room id and, once the host pins a device list, its
`host_id` there. The device list's id rule is ASCII, so a non-ASCII
`atem_id` could never pin a list, join r9 or join unlock custody (#234).
Since 2026-12-16 it is ASCII only, and non-ASCII support is removed.

**The rule** (`atem_client::identity::atem_id_ok`, the one validator; the
shared core's, so Astation's apps use it too): 1–128 bytes of
`[A-Za-z0-9-]`. That is the device list's id rule (1–128 bytes of
`[A-Za-z0-9._:-]`) in the relay room's own charset: the relay keeps only
`[A-Za-z0-9-]` of an id's ASCII, so a `.`, `_` or `:` would name another
room than the host's. Every place that reads a stored `atem_id` uses it
(`AtemConfig::load`, `AtemConfig::stored_atem_id`, `identity::atem_id`,
`atem status`); the selectors' `atem:<atem_id>` (`session::select`) and the
selected Station's routing context (`station_route`) check the same rule.

**Built once** (`identity::build_atem_id(hostname, instance_id)`), then
stored (`identity::atem_id`: the stored id when it is one, else built and
stored):

- **Host segment**: the hostname's ASCII letters, digits and `-`. Every other
  character is dropped (dots, underscores, any non-ASCII letter), never
  transliterated. Truncated to **12** characters. A shorter one is followed
  by a `-` and filler so host + filler is 12 characters; the `-` keeps the
  real hostname readable (`Genie-dc1649f-…`, not `Geniedc1649f-…`). There is
  no separator when nothing is left of the hostname or it already ends in
  `-`: then the id is filler only.
- **Suffix**: the first 8 alphanumerics of `instance_id` (the first UUID
  block, e.g. `550e8400`). This is what guarantees global uniqueness: two
  machines that share a hostname differ in the suffix.
- **Filler** is drawn from the `instance_id` pool (the chars after the 8
  used for the suffix), so it looks varied but is **stable** across
  restarts rather than fresh-random.

Examples (instance id `550e8400-e29b-41d4-a716-446655440000`):

| Hostname | `atem_id` |
|----------|-----------|
| `MacBook-Pro.local` | `MacBook-Prol-550e8400` (dot dropped, truncated to 12, no filler) |
| `host-01.lan` | `host-01lan-e2-550e8400` (digits kept, 2 filler chars) |
| `mbp` | `mbp-e29b41d4a-550e8400` |
| `私のパソコン端末` | `e29b41d4a716-550e8400` (nothing ASCII left: filler only) |
| `서버01.dev` | `01dev-e29b41d-550e8400` (the ASCII letters and digits kept) |
| `web-` | `web-e29b41d4-550e8400` (no double dash) |

Ids generated before 2026-10-01 have no separator, for example
`Geniedc1649f-956631ec`. They are ASCII and stay as they are.

**No migration.** A stored `atem_id` outside the rule (a non-ASCII one an
older build made) reads as none (`AtemConfig::load`,
`AtemConfig::stored_atem_id`) and is replaced at its next load by a fresh
ASCII id, built as above (`identity::atem_id`; the runtime resolves it at
its start). One line goes to `runtime.log`:

```
atem: this host's atem_id "<old>" isn't ASCII letters, digits and - only; replaced by "<new>". Its relay room changed: pair again (atem unpair, then atem pair)
```

Nothing of the old id is kept (no display name made from it, no note, no
`atem status` line). Atem and Astation are upgraded together (owner,
2026-12-16): no compatibility path. What a host whose id was non-ASCII
loses, for the release notes:

- **Its pairing.** Its relay room changed, so Astation no longer reaches
  it: pair again (`atem unpair`, then `atem pair`).
- **Its device keys, if they are sealed under the old id** (a host verified
  with its home Astation before device lists). `atem unpair` keeps them,
  and their unlock asks under the old id, which no reader takes now (the
  one strict `UnlockRequest::parse`), so plain re-pairing dead-ends. The
  way out is the device-key reset (`cred_agent::RESET`'s steps): move
  `~/.config/atem/cred` into a backup folder (don't delete it: it holds
  older memory keys older data may need), then `atem unpair`, then `atem
  pair`, which verifies afresh and gets the current memory key granted
  again. The runtime.log line says so when it finds a sealed key file
  naming the old id (`identity::sealed_under`): `… Its relay room changed,
  and its device keys are sealed under the old id, so pairing again needs
  the device-key reset: move ~/.config/atem/cred into a backup folder
  (don't delete it), then atem unpair, then atem pair`; when a key file
  doesn't read, it names the reset as a condition. The cred agent refuses
  an unlock for a device verified under a non-ASCII id with the same steps
  (`cred_agent::unlockable_device_id`). The old certificate's pins and the
  keys sealed under the old id are lost.
- **Its ownership of its Memory facts**, which Atem records by `atem_id`
  (`source_machine`, the harvest's origins, machine scope):
  - facts harvested from Claude's memory files under the old id are no
    longer this host's: editing such a file adds a new fact and leaves the
    old one valid (both injected into every agent on every machine), and
    deleting it no longer invalidates its fact;
  - machine-scoped facts and skills recorded under the old id drop out of
    `atem memory list` and are no longer applied here;
  - Claude's own project facts from this host are echoed into
    `CLAUDE.local.md`, since they no longer read as this machine's.

  Re-harvesting starts fresh under the new id. To clean up, review the
  facts with `atem memory list --history` and retire the stale ones with
  `atem memory invalidate <id>`. (The vault is unaffected: its client id
  is the `instance_id`.)

### `display_name`: any script

What people call the host, for a more fun experience: Chinese, Japanese,
Korean, Arabic, emoji, any script.

**The rule** (`atem_client::identity::DisplayName::new`, the one
validator, in the shared core and its bindings: `display_name_check`;
vectors `designs/protocol/fixtures/session/identity-v1.json`):

1. NFC (Unicode 18.0.0, the version the framing module pins);
2. White_Space trimmed at both ends;
3. nothing left, or nothing a reader would see: `blank`. Every
   character is blank-like (`identity::is_blank_like`): White_Space, a
   format character (Cf), a variation selector (U+180B–U+180D, U+180F,
   U+FE00–U+FE0F, U+E0100–U+E01EF), another default-ignorable code point
   (Other_Default_Ignorable_Code_Point: U+034F, U+115F–U+1160,
   U+17B4–U+17B5, U+2065, U+3164, U+FFA0, U+FFF0–U+FFF8, U+E0000,
   U+E0002–U+E001F, U+E0080–U+E00FF, U+E01F0–U+E0FFF) or U+2800 BRAILLE
   PATTERN BLANK;
4. a character of General Category Cc (`control`), Cf (`format`), Zl or
   Zp (`separator`) or Co (`private_use`): refused, the first such
   character deciding. Except the format characters real text needs, each
   only where it belongs (`identity::is_joiner`; owner's rulings,
   2026-12-17):
   - U+200D ZERO WIDTH JOINER (emoji ZWJ sequences: 👨‍💻, 🏳️‍🌈) and
     U+200C ZERO WIDTH NON-JOINER (Persian, Indic scripts), each only
     between two visible characters: never first, last, doubled, or beside
     White_Space, another blank-like character or a combining mark (before
     it, a variation selector or a combining mark counts with its base, so
     🏳️‍🌈 and 👩🏽‍💻 read);
   - the tag characters U+E0020–U+E007F only in a flag tag sequence:
     U+1F3F4, then one or more of U+E0020–U+E007E, ended by U+E007F CANCEL
     TAG (subdivision flags: 🏴󠁧󠁢󠁳󠁣󠁴󠁿).

   Every other Cf stays refused: the bidi controls (U+061C, U+200E,
   U+200F, U+202A–U+202E, U+2066–U+2069), U+200B ZERO WIDTH SPACE, U+2060
   WORD JOINER and U+FEFF among them; so are a stray ZWJ and a stray tag
   ("Genie" + ZWJ, "Genie" + U+E0041);
5. more than 64 Unicode scalar values: `too_long`.

What the rule doesn't do: an invisible character beside visible text
still reads (U+3164 or U+034F inside a name), and combining marks aren't
counted apart (within the 64 scalar values a base may carry many; a UI
clips what it shows). So names aren't unique and two may look alike: an
app shows the `atem_id` beside the name ("Showing a name", below).

A name travels only in its canonical form: what the rule gives back for it
unchanged (`DisplayName::read`).

**Where it comes from** (`identity::display_name`):

- `config.toml`'s `display_name`, set with `atem config set display_name
  "…"` (also `display-name`; refused naming why, stored canonical) and
  removed with `atem config unset display_name`. Both tell a running runtime
  (`reload`), whose next welcomes name it;
- unset, the machine's hostname exactly as the OS gives it, when that is a
  display name;
- else (a hostname too long, or with a control or format character) the
  `atem_id`'s host part (the id without its `-<suffix>`), else `atem`.

A configured value that isn't a display name (edited by hand) is ignored
and the host goes by its default; the runtime writes one runtime.log line
per such value (`atem runtime: display_name in config.toml ignored ("<value>":
<why>); this host goes by "<name>" …`, not again at a `reload` with the
same value), and `atem status` says why. So the host never sends an
invalid name: what it sends is a `DisplayName`, built only by the rule.

**Shown** in `atem status` (`Host:`, the first line: the name, where it came
from when not configured, and the `atem_id`), `atem --version` (its second
line, `host`) and `atem config show`.

### On the wire (Atem's proposal, for Astation's agreement)

The phone and Mac UI is Astation's. Atem sends the display name wherever
the host's human-readable name travels:

- **The r9 welcome** (session-v1 R9.8): an optional `display_name`, a
  string in its canonical form, read by the shared core
  (`session::r9::Welcome::display_name`; the bindings'
  `WelcomeInfo.display_name`). Atem's runtime sends it to native members
  only: by default it is the machine's full hostname, which often names a
  person (`Brents-MacBook-Pro.local`), so a scoped service or a browser
  grant, which has the host's id, gets none. A value that isn't a
  canonical display name refuses the welcome, as a malformed `verifier`
  does. No feature name: Atem and Astation upgrade together. Vectors:
  `r9-vectors-delegated-wire.json`'s `welcome` cases.
- **The strict reader's constraint.** A reader refuses the whole welcome
  for a name its own rule refuses, so a host and an app whose rules or
  Unicode data differ can't open a channel when the name falls between
  them. The rule, and the Unicode data under it, change only with Atem and
  Astation upgraded together (the owner's condition of 2026-12-16), or
  behind a welcome feature name; SDK pins are taken only from merged main.
- **The pairing `auth`** (the pairing code's, and the loopback
  `local_proof`'s), **the relay identity link's `hello`** and **the relay's
  `POST /api/pair`**: a `display_name` key beside `hostname`. Astation's
  readers take these as string maps (`[String: String]`) and look keys up
  by name, so the key is read once Astation's apps show it; `hostname`
  stays the raw hostname, which they require today.

### Showing a name (asks for Astation's agreement)

The name is for people; the `atem_id` is the host. Atem asks Astation's
apps (**Atem's proposal, for Astation's agreement**):

1. **Read every `display_name` with the core's rule, on every path**
   (`DisplayName::read`, the bindings' `display_name_check`), the
   unauthenticated pairing paths included (the LAN pairing-code `auth`,
   the relay `hello`, `POST /api/pair`), where a hostile peer isn't bound
   by the host's guarantee: a name that fails it is no name, and the app
   shows the `atem_id` instead.
2. **Show the `atem_id` beside the name wherever a host is chosen** (a
   task's target, a credential grant, a pairing approval), at least its
   8-character suffix; never in place of it, and never dedupe hosts by
   name: two hosts may share a name, or have names that look alike.
3. **Render the name in a bidi isolate** (FSI…PDI, or a text view of its
   own), so a right-to-left name can't reorder the text around it, the id
   printed after it included.

## URL handling

`atem_id` is ASCII (`[A-Za-z0-9-]`), so it goes into the relay WebSocket
URL's query as it is, with no percent-encoding:

```
wss://<relay>/ws?role=atem&code=<astation_id>&atem_id=<atem_id>
```

The relay's `sanitize_atem_id` (Astation repo, `relay-server/src/relay.rs`)
keeps `[A-Za-z0-9-]` of an id's ASCII, so it stores the same id atem
generated. Its non-ASCII allowance is no longer exercised by any atem
(Astation's to remove).

## Storage

`~/.config/atem/config.toml` (plaintext, non-sensitive):

```toml
instance_id  = "550e8400-e29b-41d4-a716-446655440000"  # auto-generated, do not edit
atem_id      = "MacBook-Prol-550e8400"                 # auto-generated, do not edit
display_name = "私のパソコン 🚀"                         # optional: atem config set display_name
```

All three are surfaced by `atem config show`.

## Code map

| Piece | Location |
|-------|----------|
| `atem_id_ok`, `DisplayName` (the rules), vectors' runner | `crates/atem-client/src/identity.rs`, `crates/atem-client/tests/identity.rs` |
| `atem_id_ok`, `display_name_check` (bindings) | `crates/atem-client-ffi/src/identity.rs` |
| The welcome's `display_name` | `crates/atem-client/src/session/r9.rs`, `src/session_protocol/r9/mod.rs` (`R9Host::set_display_name`), `src/runtime/host_bridge.rs` |
| `build_atem_id`, `atem_id` (stored or built; replaces an invalid one), `display_name`, `host_line` | `src/identity.rs` |
| `ensure_instance_id`, `stored_atem_id`, `store_atem_id_unless_valid`, `store_display_name` | `src/config.rs` |
| `relay_ws_url(relay_base, identity_code, atem_id)`; the `auth`/`hello` keys | `src/websocket_client.rs` |
| `atem config set|unset display_name` | `src/cli.rs` |

## Tests

`src/identity.rs`: the id's shape and charset (non-ASCII dropped, filler
only when nothing is left), stability, uniqueness, a stored id kept, a
non-ASCII or `.`/`_`/`:` id replaced with one log line and nothing kept,
the display name's sources and the host line. `crates/atem-client`: the
rules and `session/identity-v1.json`, the welcome's `display_name`; the
FFI and the Swift, Kotlin and WASM suites run the same vectors;
`scripts/check-r9-vectors.py` derives them independently, on Python's
own Unicode data (15.0.0 on Python 3.12): its independence holds while
every vector character is assigned, or a reserved default-ignorable, in
that data, which the checker checks.
`tests/identity_binary.rs`: the CLI, `atem status`, `atem --version` and the
replacement at the runtime's start; `tests/r9_admission_binary.rs`: a real
welcome's `display_name`.

## Open questions

1. **Multiple atem processes on one machine.** `instance_id` is per-install
   (one `config.toml`), so two atem processes sharing a config dir share an id.
   Fine: one `atem runtime` per config dir owns the Astation link and every
   other `atem` is its client ([agent-runtime.md](agent-runtime.md)); a second
   config dir is a second install with its own id.
