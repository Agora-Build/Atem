# Atem ↔ Astation connection

Status: current design (Atem v0.8.3).

How Atem reaches Astation: the link, its order, authentication, pairing, the relay, relay only for a paired host and r9's routed links, re-authentication and Station selection. AGENTS.md ("Astation Integration", "Logins and the pairing", "SSO auth", "r9 remote clients") has the full detail.

## Overview

- Only `atem runtime` holds an Astation link: one per config dir, so one per machine and user. Bare `atem` and the CLI commands open none.
- `atem pair` (a first pairing, or the verification of an existing one) and `atem cred unlock|projects` run as operations inside the runtime, on its link. See [agent-runtime.md](agent-runtime.md).
- Atem always dials out. It opens no port.
- A link is one WebSocket: local (`astation_ws`) or the paired Astation's identity room on a Station (the one Astation selected, else `astation_relay_url`; see [Station selection](#station-selection)).
- A paired host (a device list pinned, device-list files that don't open while a pairing record exists, or the control feeds on: `App::paired_host`) connects only through the relay; the local link is for pairing (owner decision 2026-12-20; Astation dropped its local Station proxy, #234 7879564098). See [Connection order](#connection-order).
- Astation authenticates the link. The relay only routes it, except for the r9 host route proof.
- session-v1, terminal-v1 and chat-v1 run only inside `atem-ch1` channels (r9) carried on the link; the link itself carries no session attachment. See the r9 appendix of [atem-session-v1.md](protocol/atem-session-v1.md).
- No host serves r8 on the link (removed in v0.9.0, #128). See [Remote sessions need r9](#remote-sessions-need-r9).

## Identity

- `instance_id`: a UUID v4 in config.toml, this install's identity.
- `atem_id`: the relay id `<host>[-<filler>]-<suffix:8>`, ASCII only (`[A-Za-z0-9-]`, owner decision 2026-12-16), built once and frozen in config.toml, in the relay URL as it is. See [atem-identity.md](atem-identity.md).
- `display_name`: what people call the host, any script; config.toml's, else the hostname. It travels beside `hostname` (below). See [atem-identity.md](atem-identity.md).
- `astation_id`: names one Astation on every transport. It is a routing id, not a secret.
- `pairing/pairing.enc` (machine-bound AES-256-GCM) is the one pairing: the Astation's id, the binding (host trust generation), and the saved session (`session_id`, `token`, `last_activity`). There is one pairing at a time.
- The pairing holds no login: the Agora tools (`atem project list`, tokens for the active project) use the owner's own `atem login` (`login.enc`). Astation's `credentialSync`, the login it shared with the pairing, `atem pair --save` and the runtime's `token` operation are retired (owner decision 2026-12-12, #234 item 3; no compatibility: Atem and Astation upgrade together, and Astation sends none). One still received is an unknown message, dropped unanswered; a record an earlier build wrote with the shared login still loads, its retired fields ignored.

```toml
astation_ws = "ws://127.0.0.1:8080/ws"             # default: Astation on this Mac
# astation_ws = "ws://192.168.1.20:8080/ws"        # or a LAN/VPN address
astation_relay_url = "https://station.agora.build"  # default (production)
# astation_relay_url = "https://station-dev.agora.build"  # dev profiles
```

`ASTATION_WS` and `ASTATION_RELAY_URL` override them. A Station that Astation selected overrides `astation_relay_url` for the runtime's link (see [Station selection](#station-selection)). There is no relay code setting: the room is the pairing's `astation_id`.

## Connection order

The runtime connects when it starts and whenever it has no link (`App::spawn_astation_connect`). Each attempt re-reads config.toml and the pairing record.

1. Read `pairing/pairing.enc` and the Station to use (`station_route::destination`). An unreadable record fails closed: no local attempt, no relay, the error as the status (`app::PAIRING_UNREADABLE`), the 30 s retry. So does an unreadable `pairing/station_route.json` ("selected Station state unreadable; no routing fallback").
2. Local: connect `astation_ws` (5 s) and authenticate without pairing. Skipped on a paired host (below).
3. Relay: only with a pairing record. Join the paired Astation's identity room on the chosen Station and authenticate without pairing, or be routed (r9). A selected Station that is down never falls back to another one.
4. Both fail: no link, and another attempt in 30 s. An HTTP 503 at the WebSocket upgrade (a reconnect that reached a replica still draining, say) gets one sooner, after 1–2 s with jitter, then the usual 30 s until a link comes up (`app/retry.rs`; Astation's note, #120 7908054663 item 3).

- A link whose socket ended counts as dropped only once its reader's queue is empty: what it read before the close is handled first, in order (at most 32 a pass, the rest at the next). A reply just before a close, such as `deviceVerified` before the Station's 1013, is never lost to it.
- A dropped authenticated link reconnects at once after it stayed up for ten seconds; shorter-lived links retry after 30 seconds to avoid flicker. Deliberate selected-Station migrations reconnect at once, and so does the Station's 1013 close right after a verification's certificate on a relay link (see [Pairing](#pairing)).
- Retry timers run on the monotonic clock, so they count awake time only.
- Without a pairing record only the local step runs.
- A paired host connects only through the relay (owner decision 2026-12-20: Astation dropped its local Station proxy, #234 7879564098). Paired here means what `App::paired_host` says (`app::paired_host_for`), set by the broker at every pass: a device list pinned, device-list files that exist but don't open while a pairing record exists (fail closed: a host that was paired never takes the local link because its list can't be read; at the runtime's start, before the list opens, any device-list file beside a record counts; with no record they don't, since the local link is for pairing, whose ceremony replaces them; with a config.toml that doesn't load the default profile's files are read), or the control feeds on. The connect loop skips the local step for it, and a local link that is up when the host becomes paired (`atem pair`'s own link, once its ceremony pins the list), or that comes up, is dropped (`App::set_paired_host`, `drop_local_link_if_relay_only`) once no operation runs on it, so `atem pair` finishes its ceremony there, and the reconnect goes through the relay, whose link proves its route at connect. No new setting and no timeout.
- The local link is for pairing: `atem pair` with no pairing record, and a paired host with no device list pinned yet (a first verification still to come, or a host verified before device lists were pinned), which still tries it first. Re-verification (`atem pair` on a pinned host whose verification isn't recorded), `atem cred unlock|projects` and every other operation of a paired host run on its relay link.
- The order applies at each connect. An established relay link stays when local becomes reachable again.
- `atem status` shows the link: `connected locally`, `connected via relay (<host> as <atem_id>)`, `routed via relay (…; no Astation)` or `not connected (retrying)`. It never shows a room code or a session.

## Authentication (device authentication v2)

Astation challenges a new local socket at once, and a relay link after Atem's `hello` (`statusUpdate{status:"hello", data:{hostname, display_name}}`):

```json
{"type":"statusUpdate","data":{"status":"auth_required","data":{
  "astation_id":"astation-…","challenge":"<64 lowercase hex>",
  "transport":"loopback|lan|relay","protocol":"2"}}}
```

- Atem refuses a challenge without `protocol: "2"`, with a malformed challenge or with another transport. There is no bearer-session fallback.
- The proof is lowercase hex HMAC-SHA256 over `astation-auth-v2\n<challenge>\n<astation_id>\n<atem_id>\n<session_id>`, sent as `statusUpdate{status:"auth", data:{session_id, atem_id, proof}}`.
- `loopback`: the key is Astation's `local-bootstrap-token` and the session id is the literal `local` (`method: local_proof`, with `hostname` and `display_name`). It works offline and needs no approval.
- `display_name` (the `hello`, the pairing code's `auth`, the `local_proof` `auth` and `POST /api/pair`): the host's display name beside the raw `hostname`, which Astation's readers still require. They read these string maps by key, so an extra key is ignored until Astation shows it. These paths come before any authentication, so a hostile peer isn't bound by the host's guarantee: Astation reads the name with the core's rule (`DisplayName::read`, `display_name_check`) and shows the `atem_id` when it fails, shows the `atem_id` beside the name in the pairing approval, and renders the name in a bidi isolate (designs/atem-identity.md "Showing a name"; **Atem's proposal and asks, for Astation's agreement**).
- Atem reads that token only on macOS, from `~/Library/Application Support/Astation/`, and only from a regular file this user owns with no group or other permission bits (opened with `O_NOFOLLOW`).
- Astation decides `loopback` from the socket's peer address. Atem can't claim it, and a LAN address never gets it.
- The bootstrap proof names no pairing, so a paired host (a pairing with a binding) takes a `loopback` challenge only from its paired Astation. One naming another `astation_id` is refused before any proof goes out, with one runtime.log line an hour (`the local Astation is <id>, not the paired <id>: using the relay`), and the same connect attempt goes on to the paired Astation's relay room. Without that, a host a phone paired, on a Mac running the Mac app, would connect locally to that Mac and never join its relay room, where the phone reaches it (found answering Astation, #120 7808168234). First pairing (no binding) is unchanged: `atem pair` needs the local Astation. On `lan` and over the relay the saved session's proof already names the paired Astation, and re-authentication answers only the Astation the link authenticated.
- `lan` and `relay`: the key is the saved session token and the session id is the real one. The token crosses the wire only in the grant.
- Astation, not the relay, checks the proof. It answers `auth{status:"granted", session_id, token}`, `authenticated`, `auth{status:"denied", message}` or `error{message}` (expired or pairing required).
- Test vector (`device_auth_proof_matches_protocol_vector`): token `token-abc`, challenge `challenge-123`, Astation `astation-home`, Atem `atem-office`, session `session-456` → `9fde5ba861c1a159d377b89e6fb3f92d245795998af958f5db3ad343d589d0ba`.
- Bounds: the challenge within 5 s on local and 10 s on the relay; everything after it within 300 s.
- The proof runs one way. Atem proves itself to Astation and doesn't authenticate Astation in return: it accepts `authenticated` or `auth{granted}` from whoever answered (`auth_response_saving`, no proof checked), and takes the challenge's `transport` on the peer's word. Anything that ends the socket can answer as Astation: the relay operator, an active attacker on a `ws://` link, another process listening on `127.0.0.1:8080`.

The saved session:

- The one session works on every non-loopback transport. Every challenge names the same `astation_id`, so a session made on the LAN authenticates through the relay, and the other way round.
- It expires after 7 days without activity. A successful proof refreshes it, and so does traffic on the link (at most once a minute).
- Background connects and re-authentication never pair. A refused or expired session fails the attempt with `The saved Astation session expired or was refused. Run `atem unpair`, then `atem pair`.`
- Only `atem pair` creates a pairing record. Other connects only update the bound pairing's session.
- Each authentication captures the trust generation, binding and session it started under. A reply is applied only while they are unchanged (`Captured::apply` under `trust_gen.lock`), so a reply after `atem unpair` or a new pairing is dropped.

## Pairing

`atem pair` is the one command that sets a host up. The runtime decides, from the profile as the operation starts, what to do (`status::pair_start`); the command reads it the same way first, for the rows that connect to nothing:

| Profile | `atem pair` |
|---|---|
| Not paired, or a record without a current binding | Pairs (the steps below), then verifies the device |
| Paired, and this pairing isn't verified with its device list pinned (a ceremony that stopped, failed or was cancelled; a verification with no device list) | Verifies the existing pairing, on the next host trust generation |
| Paired and verified | Prints the status and `Already paired. Replace the pairing: atem unpair, then atem pair`; exit 0; connects to nothing |
| Revoked; verified with no device list on a host that froze on a list before; a trust state (`cred/state.json`) that doesn't read | Refused offline, exit 1, saying what to do |

On the two rows that connect it first asks, once, where agents may start ([agent-hosting.md](agent-hosting.md), "Configuration"). After a run that succeeds it installs the boot service (agent-hosting.md, "The boot service"); on a paired and verified host it installs a missing one. A first pairing:

1. Local first: connect `astation_ws` with pairing allowed. On loopback the bootstrap proof authenticates and the challenge names the Astation. On a LAN or VPN address Atem sends an eight-digit code; the user approves it in Astation within 5 minutes, and Astation grants a session.
2. Else the relay: `POST <Station>/api/pair` returns a pairing room code. Atem joins that room with its `atem_id` and prints the code, which the user enters in Astation.
3. The token-free pairing bootstrap v1: Atem sends `pairing{v:1, op:"hello", id}` every 3 s until `pairing{v:1, op:"introduction", id, astation_id}` (at most 600 s, the room's life) or `pairing{op:"error", id, code}`. Received `pairing` frames are read strictly (`pairing_wire::parse`: ≤ 4096 bytes, exact fields).
4. The `astation_id` is only a routing hint. Atem opens the identity link to that room with the same `atem_id`. Its `auth` carries the room's code as `pairing_code` and the hello's `id` as `pairing_attempt_id` (with `hostname`, `display_name` and `atem_id`), so Astation attaches it to this attempt, and Astation grants the session there.
5. Atem binds the pairing in the next host trust generation (`pairing::bind_new`), installs the link as the runtime's link, and verifies the device on it.

- No account credentials cross during pairing, or after it.
- Device verification is commit-then-reveal: a 12-character safety code the user compares, the approval on the Astation device (a Mac, an iPhone or an Android phone), then the signed `deviceVerified` applied atomically. A failure keeps the pairing, and `atem pair` again retries the verification. See [e2e-encryption.md](e2e-encryption.md#devices).
- `atem pair` on a paired host that isn't verified with its device list pinned verifies the existing pairing: on the runtime's link, authenticated with the saved session. It first moves the pairing to a new binding in the next host trust generation (`pairing::rebind_for_verification`, durable before `verifyCommit`), because every ceremony reveals a fresh `host_channel_key`. The Astation and session stay.
- Verification pins the account's signed device list. Relay only (a paired host's) and the host route proof build on it. See [account-trust.md](account-trust.md).
- On a re-verify the Station delivers `deviceVerified`, then closes that socket with 1013, so the host reconnects and proves its route under the new list (Astation PR #81). The certificate is applied as on a live link and the verification succeeds (K rotation v2 sends nothing after it on the link: a host lacking `K` hints the managers, `key_needed`).
- While a verification (a first pairing's or an existing pairing's) whose certificate came over the relay is finishing, the next connect attempt waits, at most 10 s. The whole attempt waits, its local step too, not only the relay. It starts at the certificate, so it never waits on an operation that is itself waiting for a link. Once the operation ends ok, the runtime's next pass reads the device list it pinned, and only then does the reconnect start: the new link answers the relay's challenge with the new `host_channel_key` at the new head, never the old ones. A failed operation releases it at once. A certificate that came over a local link holds nothing: the pin makes the host paired, so that local link is dropped once the operation ends, and the host reconnects through the relay (see [Connection order](#connection-order)).
- `atem pair` on a pairing the Astation already verified prints the status and `Already paired. Replace the pairing: atem unpair, then atem pair`, and connects to nothing, when a device list is pinned (in any state: frozen, held or damaged lists are never verified over). Without one (no device-list file at all: a host verified before device lists were pinned), it runs the ceremony again, which pins the list (owner decision 2026-11-08, #128; see [Remote sessions need r9](#remote-sessions-need-r9-planned)): a verification like any other, with fresh device keys, on the next host trust generation. A host that froze on a list before is refused offline, and so is a revoked device (`atem unpair`, then `atem pair`). A `verifyCommit` unanswered within 15 s fails the verification.
- `atem unpair` commits the next host trust generation, removes the pairing record and tells a running runtime, which drops that pairing's link with its attachments.

## Relay identity room and Stations

- The Station is the relay service: the one Astation selected, else `astation_relay_url`. `https://` becomes `wss://` (`http://` becomes `ws://`).
- Atem joins `<station>/ws?role=atem&code=<astation_id>&atem_id=<atem_id>`.
- Astation keeps a room named by its id. The relay tells the Atems in one room apart by `atem_id`.
- The room code authorizes nothing. A session proof, or the host route proof, is still required.
- The production Station `https://station.agora.build` is the compiled default. Dev profiles set `https://station-dev.agora.build` in config.toml.
- Vault, memory and skills HTTP calls use the Station from `ASTATION_RELAY_URL`, `astation_relay_url` or the default, with the pairing's session id (`auth::require_pairing`). They do not follow a selected Station.

Transport security:

- A relay link is WSS.
- A direct link to a LAN or VPN address is plaintext `ws://`. The proof shows possession of the token. It doesn't encrypt the link or stop an active man-in-the-middle.
- A session grant crosses such a link in the clear.
- Atem doesn't authenticate Astation when it connects (see Authentication), so a direct link is open to an active attacker at pairing and afterwards, not only "during initial pairing". WSS certificate pinning is not implemented.
- r9 channel traffic (`atem-ch1`) is end-to-end encrypted on any link, and both ends are authenticated inside the channel.
- Before v0.9.0 an r8 host (no device list) also sent session-v1, terminal-v1 and chat-v1 on this link, readable and forgeable by whatever ended the socket. r8 is no longer served (next section).

## Remote sessions need r9

Built in v0.9.0 (#128, PR #221; owner decision 2026-11-08, Astation agreed the timing on #128, 2026-12-04). Atem serves remote sessions only over r9 (`atem-ch1`).

Before:

- A host with a pinned device list admitted remote clients only through `atem-ch1` channels and refused an r8 `hello` on the link.
- A host without one (a pairing verified before device lists were pinned and not verified since) welcomed an r8 `hello` from the paired Astation on the link: `view` and `control` for 24 h, with session-v1, terminal-v1 and chat-v1 readable by the relay. The peer was not authenticated to Atem (Authentication, above), so the relay operator, a `ws://` attacker or a local listener on `127.0.0.1:8080` could take that role.

Now:

- Every host refuses an r8 `hello` on the link (`unsupported_version`, `revision: 9`; any other session-family message too, on the Astation-authenticated link; a routed link drops them unanswered). The link has no session attachment, principal or 24 h authorization of its own.
- A host without a pinned list serves no remote client until one is pinned. Local agents, the terminal and the Astation operations (`atem pair`, `atem cred …`, Station selection) are unaffected.
- `atem pair` pins the list (see [Pairing](#pairing); `atem unpair`, then `atem pair`, also works).
- `atem status` shows `Authorization: not authorized (no device list pinned; Atem serves remote sessions only over r9: run atem pair)`, `r9 only (each client's channel is authorized by the device list)` with a list, or `not authorized (the device list failed to open; see Device list)` with one that failed to open. On a paired host runtime.log gets a line at start and when a list goes away (`atem runtime: no device list pinned; remote sessions are served only over r9 (run atem pair)`; an unpaired host says nothing: `atem pair` comes first), and one per refused `hello`.
- The clear relay push messages (`push_approval`, `push_resolved`) are gone; the sealed hints of r9 stay.
- No Station change. Astation's apps already use r9. An Astation that still reached a host over r8 stops working with this release.

The wire rules are in the r9 appendix of [protocol/atem-session-v1.md](protocol/atem-session-v1.md) ("No r8 admission").

## Station selection

Astation can pick the Station for this Atem. This is station-route v1, released in Atem v0.8.2. The wire contract is [protocol/station-route-v1.md](protocol/station-route-v1.md).

- On an authenticated Astation link the runtime asks for a selection every 30 s. Astation's offer is a Station origin, signed with an HMAC under the saved session token. The token is never sent. Atem checks the offer against its pairing, saves it and acknowledges it with a second HMAC.
- Atem stores `pairing/station_route.json` (0600): the signed offer with its request context and revision. It is routing metadata only. It holds no token or other credential. `atem unpair` removes it. A selection saved under another binding, trust generation or session id is ignored.
- For the runtime's WebSocket link the Station is chosen at each connect (`station_route::destination`): the saved selection first; with none, `ASTATION_RELAY_URL`, then `astation_relay_url` in config.toml, then `https://station.agora.build`. While a selection is saved, the env variable and config.toml do not move that link.
- A selected Station that is down is retried every 30 s. There is no fallback to the production or configured Station. A damaged selection file stops the connect. A selection an older build saved (exactly its shape, with the removed host policy's `direct_blocked`) is no selection: the configured Station is used until Astation's next offer, and the runtime removes the file at its start, under the pairing lock, with one runtime.log line (a CLI reading it neither removes nor reports it): a host whose selected Station is neither its configured one nor the default needs `astation_relay_url` set to meet Astation again.
- A changed selection reconnects a relay link to the new Station once any running pairing or unlock operation ends; a local link reaches no Station and stays (a paired host's is dropped by relay only, and its reconnect uses the selection). Workers, sessions and receipts keep going. Clients open fresh channels.
- Vault, memory and skills HTTP calls and the first relay registration of `atem pair` do not follow the selection. They use `ASTATION_RELAY_URL`, `astation_relay_url` or the default.
- **Not implemented:** following the selected Station for those HTTP calls. It needs its own authorization and token-audience contract.
- `atem status` shows the Station in use on the `Relay` line (`connected via relay (<host> as <atem_id>)`).
- Without Astation's selection, switching Stations means changing `astation_relay_url` (or `ASTATION_RELAY_URL`) and running `atem runtime restart`. There is no `atem runtime reload` command.

## Relay only

- A paired host (see [Connection order](#connection-order)) reaches Astation only through the relay. With the relay unreachable there is no local fallback: the 30 s retry.
- A paired host's local link (`atem pair`'s own, once its ceremony pinned the list) is dropped once no Astation operation runs on it; no new channel or operation is handed it meanwhile. A local link that (re)authenticates on a paired host is dropped the same way. The reconnect goes through the relay.
- First pairing (no record) still tries local first.
- The host policy of earlier builds (session-v1 §R9.8a: a manager's `relay_only`, set inside an r9 channel) is removed (owner decision 2026-12-20): a paired host is relay only anyway. Its files (`pairing/host_policy.json`, `host_policy.pending`) are read by nothing; `atem unpair` tidies them away.

## Routed links (host route proof, §R9.7b)

- The relay challenges every host connection: `{"type":"relay","op":"host_challenge","v":1,"nonce","room"}`.
- A host with a pinned device list that can serve (not held, frozen or faulted; journal not halted) answers the first challenge from the link's reader, before Astation authenticates. The answer is `host_route{proof}`, signed by `host_channel_key` at the list's head for the link's `atem_id` and room. Any other host sends nothing.
- One proof at a time. A proof with no verdict for 35 s counts as unanswered (one runtime.log line from the reader). The link then answers a fresh challenge on the same connection 30 s after that mark (or 30 s after a verdict that left it unrouted), even once Astation authenticated it; never once routed. The mark only enables the fresh challenge: a verdict counts for the link's latest proof however late it comes, since the Station never sends an earlier attempt's verdict after its next challenge. The fresh proofs speak for the identity of the link's first proof: never under another one (that retires the link's route, and the link reconnects once, so the new connection proves its route under the new identity), and never on a socket the bridge retired (`retire_route`). The Station sends one with a fresh nonce 65 s after a failed admission, so a stalled admission recovers with no reconnect (agreed with Astation, #120 7273981239; Astation PR #268). The fresh proof's `host_route_ok` counts as a first proof's does.
- The relay checks the proof against its own copy of the log and answers `host_route_ok` or `host_route_refused{code}`. A refusal drops the link, and Atem retries. While the refusal is `unknown_host` (the Station's list no longer holds this host, and the host's own list hasn't caught up), the retries slow: 30 s, then doubling, at most 5 minutes, back to 30 s after any other outcome; `atem status`'s Relay line adds `the Station says this host isn't on the device list, perhaps removed; re-pair: atem unpair, then atem pair` meanwhile (`app/retry.rs`; Astation's note, #120 7908054663 item 2).
- A local link answers no challenge: one that comes there is ignored with one runtime.log line. The route proof Atem once gave a Station through Astation's `:8080` proxy, with its own proof kind (`atem-host-route-proxy`), is removed with that proxy (owner decision 2026-12-20, #234 7879564098).
- Carrier (A), owner-present: the Mac is in the room and authenticates the link as above. Pairing, first verification and a held host's reconciliation use it.
- Carrier (B), the proved route: the relay creates or holds the room without the Mac. A held or unpinned host only has (A).
- A link the relay routed and no Astation authenticated is held routed (`App::astation_routed`). It carries r9 channels and push relay messages only: never r8, Astation operations, credentials or mark tasks.
- A routed link has no auth timeout and isn't retried while it lasts. One that drops within 10 s of being routed (or of a failed authentication) retries after 30 s, else at once.
- The verdict counts in either order relative to Astation's `auth_required`.
- Astation's later `auth_required` upgrades a routed link with the connect path's semantics (300 s). A denial keeps it routed. The upgrade keeps the link's channels (see [Re-authentication](#re-authentication)).
- After enrollment or a reconciliation, a relay link that proved no route reconnects once, so it proves its route. It waits for a running operation and a pending admission (≤ 30 s). A local link is dropped instead (a paired host connects only through the relay), and the relay link that replaces it proves its route at connect.
- After a re-verify the reconnect proves its route under the new list: it waits for the verification and the list it pinned (see [Pairing](#pairing)).
- `atem status` shows `Authorization: r9 routed (no Astation)`.

## Re-authentication

- Astation sends `auth_required` on an already-authenticated socket when it alone reconnected to the relay, or when a manager re-checks the host (the Mac's Astation, or a phone's home link) (`app/reauth.rs`).
- Atem ignores every other Astation request until it accepts the proof. `atem status` says `Authorization: not authorized (Astation is authenticating the link again)`, its Relay line the link up (`connected locally`, or `connected via relay (…)`).
- It answers only the pinned Astation, non-interactively, with the connect path's proof (`AstationClient::answer_auth_required`, the shared `auth_proof`).
- Success restores the link as a new link generation (the host re-reads the pairing's identity; the Station link starts afresh); the link gets no attachment.
- The link's r9 channels go on throughout (session-v1 R9.7a item 6, Atem's amendment at Astation's request, #120 7669966860; the owner's order of work, 2026-12-13). A channel's authority is `atem-ch1`'s and the device list's, never Astation's: its envelopes are demultiplexed first and served during the re-authentication, and they run on the channel layer's own generation (`App::r9_channel_gen`), which moves with each new socket's link and never at a re-authentication. Handles, attachments, leases, queued and in-flight work, approvals and subscriptions stay; clients see nothing. Astation authenticating a routed link keeps them the same way. The routers keep the handles across it (session-v1 R9.7a "Scope of a handle", for Astation's confirmation).
- The link in its window is still the live link: the 5 s pairing check and a `reload` (`atem unpair`, `atem logout`) treat it as such, so no parallel connect replaces it, and a dropped or replaced link takes the window with it. Relay only holds in the window: a paired host's local link refuses new `open`s and is dropped once no operation runs on it, and at Astation's acceptance it is scheduled again for the authenticated link.
- An authenticated link's channels end:
  - when its re-authentication fails (denial, expiry, another `astation_id`, no answer within 15 s): the socket closes, link loss;
  - when the pairing changed meanwhile: a new pairing or an unpair drops the link (the 5 s check, the `reload`), link loss; an unpair also removes the device list, which ends the channels with each live handle's `close{closed}` as soon as the removal is read, whether or not Astation answered;
  - when the identity the link names isn't the one the host runs under (another account, device or trust generation): each live handle's `close{closed}` on the same socket, the socket kept. Genesis and `host_channel_key` change only at a re-pin, which ends the channels when the pin is read (in the window or not); with the control feeds on, the identity reconnect (host-work-v1 §11.4) then drops that socket once the re-authentication ended.
- A routed link whose authentication fails for any reason (another `astation_id` included) stays routed with its channels.
- Denial, expiry, another `astation_id`, or no answer within 15 s leaves a notice and closes the socket for the normal reconnect. It never pairs.
- The link has no lifetime of its own (the 24 h r8 attachment authorization is gone); each r9 channel has its own.

## Switching Stations and pairings

- Astation's selection changes the runtime's Station without a restart (see [Station selection](#station-selection)).
- Otherwise set `astation_relay_url` (`atem config set astation_relay_url <url>`) or `ASTATION_RELAY_URL`, then run `atem runtime restart`. config.toml is re-read at each connect attempt, but an established link keeps its Station until it drops, and the runtime reads the env variable from its own environment. `atem runtime restart` keeps the sessions.
- A saved selection beats that setting. To leave it, Astation selects another Station, or run `atem unpair` and `atem pair`.
- `atem unpair` and `atem logout` tell a running runtime (they never start one) to `reload`: it re-reads the config and drops a link whose pairing changed, with its attachments. The runtime also checks the pairing every 5 s, so an unpair takes effect either way. `reload` is not a CLI command and does not move a healthy link to another Station.
