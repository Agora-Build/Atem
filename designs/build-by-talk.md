# Build by Talk: get the whole project clear by talking

**Not implemented**: planned.

Build by Talk is a voice conversation with your project. It knows the project's own
context, and can ask the coding agents in Atem for information or hand them work.

## Goal

Talk to your project by voice from the phone or the Mac: ask what's going on,
brainstorm, and steer the coding agents ("build function A instead of B",
"draw a diagram of the auth flow"). The voice agent answers simple questions
from the project's context and hands real work to the coding agent running in
Atem.

This is an **Astation** feature. It is not `atem serv convo`, which is a test
page for ConvoAI demos.

## Shape

```
Phone / Mac (Astation)                 Relay                        Coding machine (Atem)
┌────────────────────────┐   ┌───────────────────────────┐   ┌──────────────────────────────┐
│ voice UI               │   │ per-repo knowledge        │◄──│ atem agent launch sessions   │
│ ConvoAI session (cloud)│──►│ store (retrieval)         │   │ curate + upload (opt-in)     │
│ tool orchestration     │   └───────────────────────────┘   │                              │
│ read-back, approvals   │──── authenticated link ──────────►│ live state, chat-v1 submit,  │
└────────────────────────┘    (session-v1 / chat-v1)         │ receipts, approvals, artifacts│
                                                             └──────────────────────────────┘
```

- **Astation** (phone/Mac) owns the voice UI, the cloud ConvoAI session
  (ASR/LLM/TTS or an MLLM), the tool calls, read-back confirmation, approval
  taps and announcing completions.
- **The relay** hosts one knowledge store per repo with retrieval for the
  voice agent.
- **Atem** is the source: every session started with `atem agent launch` in a
  repo's checkout feeds that repo's knowledge, and Atem serves live state and
  actions over the existing authenticated link.

## Repo and scope

- A repo is known by its normalized git remote (the key Atem Memory already
  uses), so its sessions on different machines share one knowledge store.
- **Enabled per repo, opt-in.** Nothing is uploaded until the user enables
  voice context for that repo. Astation shows what has been uploaded and
  can delete it (all of it, or per item).

## What Atem uploads — only what is necessary

From sessions launched by `atem agent launch` in an enabled repo:

- per-turn or per-session summaries (prompt intent, outcome), decisions
- docs the agents created or changed under allowlisted paths (e.g. `designs/`,
  `docs/`, plans), as text
- commit messages of the repo
- the session's summary (`summary.md`)

Not uploaded: raw tool output, full transcripts, terminal recordings, source
files outside the allowlist, environment, credentials. Everything passes the
credential redactor (as chat output does) before upload; anything the
redactor flags is dropped, not masked and sent.

Uploads are incremental with an offline queue (like Atem Memory's), keyed by
repo; deleting the repo's voice context on Astation removes it from the
relay and stops uploads until re-enabled.

## Encryption boundary

- The **knowledge store is readable by the relay and the voice LLM**, which
  must read the text to retrieve and answer. That is why it is opt-in per
  repo and limited to the curated content above.
- **Memory, vault and credentials stay end-to-end encrypted** and are never
  part of the knowledge store.

## Live state and actions — tools, not RAG

RAG answers "what did we decide / what has been done". Anything about *now*
or anything that changes code goes through Astation → Atem over the
authenticated link, with the existing protocol:

| Voice intent | Path |
|---|---|
| "What's Claude doing?" | session-v1 registry: activity, pending approvals |
| "What did it just say?" | chat-v1 history of the session |
| "Build A instead of B" | read-back confirmation, then a chat-v1 `submit` (lease, receipt; never resent); the reply and `complete` are announced when they arrive |
| "Draw a diagram of …" | an ask to the coding agent; the result is shown in Astation (artifact read) |
| Approvals | stay taps on the card or notification; not by voice |

Coding turns take minutes: the voice agent never blocks on them. It says
"I've asked Claude" and announces the completion later from the chat events.

## Work split

- **Astation:** voice UI (push-to-talk/continuous), ConvoAI session, tool
  definitions and orchestration, read-back, completion announcements, the
  per-repo enable/inspect/delete UI.
- **Relay:** per-repo knowledge store, retrieval API for the voice agent
  (scoped to the account and repo), deletion.
- **Atem:** per-repo opt-in state, collection and curation from launched
  sessions, redaction and allowlist, incremental upload with queue; an
  `artifact` read for generated files. Live state, history, submit, receipts
  and approvals already exist.

## Open questions

- Retrieval: relay-hosted service called by the voice agent as a tool, or a
  custom-LLM endpoint that adds retrieved context — or ConvoAI's own knowledge
  base if it has one that fits.
- Summaries: generated by Atem (which model, where it runs, cost), or taken
  from the agent's own turn text.
- Default allowlist of doc paths per repo, and how the user edits it.
- Which sessions the voice agent may drive: the repo's sessions on all
  machines; account trust (`designs/account-trust.md`), which this needs, was
  released in Atem v0.8.0.
