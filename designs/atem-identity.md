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
| `display_name` | 1–64 characters, any script (e.g. `私のパソコン 🚀`) | what people call the host: Astation's apps show it | `config.toml` (optional) |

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
`atem status` line). Its relay room changed, so Astation no longer reaches
the host: **re-pair if your id was non-ASCII** (`atem unpair`, then `atem
pair`); the release notes say so. Such a host could never pin a device
list, so no signed state is lost. Atem and Astation are upgraded together
(owner, 2026-12-16): no compatibility path.

### `display_name`: any script

What people call the host, for a more fun experience: Chinese, Japanese,
Korean, Arabic, emoji, any script.

**The rule** (`atem_client::identity::DisplayName::new`, the one
validator, in the shared core and its bindings: `display_name_check`;
vectors `designs/protocol/fixtures/session/identity-v1.json`):

1. NFC (Unicode 18.0.0, the version the framing module pins);
2. White_Space trimmed at both ends;
3. nothing left, or nothing but White_Space and the joiners of step 4:
   `blank` (no name that shows as nothing);
4. a character of General Category Cc (`control`), Cf (`format`), Zl or
   Zp (`separator`) or Co (`private_use`): refused, the first such
   character deciding. Except the format characters real text needs
   (`identity::is_joiner`; owner's ruling, 2026-12-17): U+200D ZERO WIDTH
   JOINER (emoji ZWJ sequences: 👨‍💻, 🏳️‍🌈), U+200C ZERO WIDTH
   NON-JOINER (Persian, Indic scripts) and the tag characters
   U+E0020–U+E007F (subdivision flags: 🏴󠁧󠁢󠁳󠁣󠁴󠁿). Every other Cf stays
   refused: the bidi controls (U+061C, U+200E, U+200F, U+202A–U+202E,
   U+2066–U+2069), U+200B ZERO WIDTH SPACE, U+2060 WORD JOINER and U+FEFF
   among them;
5. more than 64 Unicode scalar values: `too_long`.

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
  `WelcomeInfo.display_name`). Atem's runtime always sends it. A value that
  isn't a canonical display name refuses the welcome, as a malformed
  `verifier` does. No feature name: Atem and Astation upgrade together.
  Vectors: `r9-vectors-delegated-wire.json`'s `welcome` cases.
- **The pairing `auth`** (the pairing code's, and the loopback
  `local_proof`'s), **the relay identity link's `hello`** and **the relay's
  `POST /api/pair`**: a `display_name` key beside `hostname`. Astation's
  readers take these as string maps (`[String: String]`) and look keys up
  by name, so the key is read once Astation's apps show it; `hostname`
  stays the raw hostname, which they require today.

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
`scripts/check-r9-vectors.py` derives them independently.
`tests/identity_binary.rs`: the CLI, `atem status`, `atem --version` and the
replacement at the runtime's start; `tests/r9_admission_binary.rs`: a real
welcome's `display_name`.

## Open questions

1. **Multiple atem processes on one machine.** `instance_id` is per-install
   (one `config.toml`), so two atem processes sharing a config dir share an id.
   Fine: one `atem runtime` per config dir owns the Astation link and every
   other `atem` is its client ([agent-runtime.md](agent-runtime.md)); a second
   config dir is a second install with its own id.
