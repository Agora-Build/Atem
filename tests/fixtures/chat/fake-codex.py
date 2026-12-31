#!/usr/bin/python3 -I
# Stand-in for the Codex TUI in Atem's Codex chat tests. Like Codex it runs
# every command of $CODEX_HOME/hooks.json (the entries Atem installed, through
# `sh -c`) for each lifecycle event, and writes the rollout
# $CODEX_HOME/sessions/2026/10/17/rollout-2026-10-17T00-00-00-<session>.jsonl
# as Codex 0.162.1 does (designs/fixtures/codex-hooks/README.md): nothing
# before the first prompt (SessionStart is lazy), then per turn
# task_started, UserPromptSubmit, the UserMessage item, ... task_complete.
#
# Terminal input: typed text, or a bracketed paste, goes into the composer;
# Enter submits it as a prompt ("/new": a new session and rollout, its
# SessionStart at the next prompt, as Codex does); "/model <name>" switches
# the model ("Set model to <name>" on the screen, the name in $FAKE_DIR/model);
# a lone Esc interrupts the running turn (Interrupt hook, turn_aborted);
# Ctrl+C empties the composer; an empty one is noted ("quit": Codex would).
# Control files in $FAKE_DIR (written by the test):
#   complete       the running turn answers "reply <n>" and ends
#   ask-<n>.json   a tool call needing approval ({tool_name, tool_input}):
#                  PreToolUse, then the PermissionRequest hook runs with it;
#                  allowed: PostToolUse and a CommandExecution item
#                  no decision: its own dialog, where a typed "y" allows
#   deaf           Esc is ignored (the turn goes on)
#   steer          as Codex 0.173 does: Enter while a turn runs steers the
#                  input into it (UserPromptSubmit with the running turn's
#                  turn_id, then its UserMessage item in that turn: "steered
#                  <turn> <text>"); without it, such input is dropped
#   question       a Codex 0.173 prompt is drawn ("question <view>"), by
#                  the file's content: empty, the request_user_input view;
#                  "plan", "Implement this plan?"; "limits", the rate-limit
#                  model switch; removing the file clears the screen
#                  ("answered")
#   box            its composer is drawn as Codex 0.180.0 draws it, empty with
#                  its hint; Up brings back what was sent or emptied with
#                  Ctrl+C before. While the file says "stuck", Ctrl+C does
#                  nothing; "kept", what it empties never comes back
#                  A prompt that starts with "!" is then a shell command, as in
#                  0.180.0: a turn of its own that runs it in `sh` ("shell
#                  <turn> <text>") and records it, with its output, when it is
#                  over ("ran <turn>"); an Esc ends the shell alone, recorded as
#                  aborted, or on the "!" alone turns shell mode off. A message
#                  sent meanwhile is queued ("queued <text>"): it goes once the
#                  shell is over, but an Esc puts it back into the composer
#                  ("back <text>")
#                  A paste of more than 1,000 characters is folded, as in 0.180.0
#                  (LARGE_PASTE_CHAR_THRESHOLD): it goes whole with its Enter, and
#                  a "!" in it turns nothing on, so it is a message then
#   untaken        beside `box`: a "!" prompt stays in the composer, its Enter not
#                  taken ("left <text>"), until Ctrl+E, Ctrl+U and a Backspace
#   unrecorded     beside `box`: a "!" prompt leaves the composer, and nothing is
#                  recorded ("forgot <text>")
#   as-message     beside `box`: a "!" prompt goes as a message
#   exit           the agent exits (SessionEnd)
# What it saw, in $FAKE_DIR/events: "started", "new <session>",
# "prompt <turn> <text>", "model <name>", "emptied <text>", "quit",
# "completed <turn>", "interrupted <turn>", "asked <n>", "answer <n> <behavior>", "dialog <n> allow".
import json, os, select, subprocess, sys, time, tty, uuid

# `login status` is answered first, as Codex CLI 0.177.3 answers it (on
# stderr), by $FAKE_AUTH_STATUS: signed_in (default), signed_out, key or
# third_party (both a key), or hang (sleeps past Atem's 15 s timeout); the
# content of $FAKE_AUTH_FILE instead, when that file exists.
# `login --device-auth` prints its link and user code ($FAKE_LOGIN_USER_CODE,
# default FAKE-12345) as Codex does, waits for $FAKE_LOGIN_APPROVE to exist
# (when set; else none), writes signed_in to $FAKE_AUTH_FILE and exits 0.
CODEX_STATUS = {
    "signed_in": "Logged in using ChatGPT",
    "signed_out": "Not logged in",
    "key": "Logged in using an API key - sk-proj-***ABCDE",
    "third_party": "Logged in using an API key - sk-proj-***ABCDE",
}
def fake_auth():
    path = os.environ.get("FAKE_AUTH_FILE")
    if path and os.path.isfile(path):
        return open(path).read().strip()
    return os.environ.get("FAKE_AUTH_STATUS", "signed_in")
def device_login():
    print("\nWelcome to Codex [v\033[90m0.177.3\033[0m]\n"
          "\033[90mOpenAI's command-line coding agent\033[0m\n\n"
          "Follow these steps to sign in with ChatGPT using device code authorization:\n\n"
          "1. Open this link in your browser and sign in to your account\n"
          "   \033[94mhttps://auth.openai.com/codex/device\033[0m\n\n"
          "2. Enter this one-time code \033[90m(expires in 15 minutes)\033[0m\n"
          "   \033[94m" + os.environ.get("FAKE_LOGIN_USER_CODE", "FAKE-12345") + "\033[0m\n",
          flush=True)
    approve = os.environ.get("FAKE_LOGIN_APPROVE")
    deadline = time.time() + 600
    while approve and not os.path.exists(approve) and time.time() < deadline:
        time.sleep(0.05)
    if approve and not os.path.exists(approve):
        sys.exit(1)
    if os.environ.get("FAKE_AUTH_FILE"):
        with open(os.environ["FAKE_AUTH_FILE"], "w") as f:
            f.write("signed_in\n")
    print("Successfully logged in", flush=True)
    sys.exit(0)
if sys.argv[1:3] == ["login", "--device-auth"]:
    device_login()
if sys.argv[1:3] == ["login", "status"]:
    state = fake_auth()
    if state == "hang":
        time.sleep(60)
        sys.exit(1)
    print(CODEX_STATUS.get(state, CODEX_STATUS["signed_in"]), file=sys.stderr)
    sys.exit(1 if state == "signed_out" else 0)

ctl = os.environ["FAKE_DIR"]
os.makedirs(ctl, exist_ok=True)
events = open(os.path.join(ctl, "events"), "a", buffering=1)
home = os.environ["CODEX_HOME"]
try:
    hooks = json.load(open(os.path.join(home, "hooks.json")))["hooks"]
except Exception:
    hooks = {}
try:
    tty.setraw(0)
except Exception:
    pass

day = os.path.join(home, "sessions", "2026", "10", "17")
os.makedirs(day, exist_ok=True)


def new_session():
    global session, rollout, ordinal, started
    session = str(uuid.uuid4())
    rollout = os.path.join(day, "rollout-2026-10-17T00-00-00-%s.jsonl" % session)
    ordinal = 0
    started = False


new_session()


def commands(event):
    return [h["command"] for group in hooks.get(event, []) for h in group["hooks"]]


def payload(event, extra):
    p = {"session_id": session, "transcript_path": rollout, "cwd": os.getcwd(),
         "hook_event_name": event, "model": "fake"}
    p.update(extra)
    return p


def fire(event, extra=None):
    for command in commands(event):
        subprocess.run(["sh", "-c", command], input=json.dumps(payload(event, extra or {})).encode(),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def record(kind, body):
    global ordinal
    ordinal += 1
    now = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".%03dZ" % (int(now * 1000) % 1000)
    with open(rollout, "a") as f:
        f.write(json.dumps({"timestamp": stamp, "ordinal": ordinal, "type": kind, "payload": body}) + "\n")


def item(turn, it):
    ms = int(time.time() * 1000)
    record("event_msg", {"type": "item_completed", "thread_id": session, "turn_id": turn, "item": it,
                         "started_at_ms": ms, "completed_at_ms": ms})


turn, n_turns = None, 0


def allowed(n, request):
    fire("PostToolUse", dict(request, turn_id=turn, tool_use_id="exec-%d" % n, tool_response="ok"))
    item(turn, {"type": "CommandExecution", "id": "exec-%d" % n,
                "command": ["/bin/bash", "-lc", request["tool_input"]["command"]],
                "status": "completed", "aggregated_output": "ok", "exit_code": 0})


def submit(text):
    global started, turn, n_turns
    if not started:
        started = True
        fire("SessionStart", {"source": "startup"})
    n_turns += 1
    turn = "turn-%d" % n_turns
    record("event_msg", {"type": "task_started", "turn_id": turn,
                         "turn_attribution": {"turn_id": turn, "turn_trigger": "user"}})
    fire("UserPromptSubmit", {"turn_id": turn, "prompt": text, "permission_mode": "default"})
    item(turn, {"type": "UserMessage", "id": "user-%d" % n_turns,
                "content": [{"type": "text", "text": text, "text_elements": []}]})
    events.write("prompt %s %s\n" % (turn, text))


shell = None  # the "!" command that runs: its text, its process and its output
behind = []  # the messages sent while it runs, which Codex keeps in a queue


def run_shell(text):
    global started, turn, n_turns, shell
    if not started:
        started = True
        fire("SessionStart", {"source": "startup"})
    n_turns += 1
    turn = "turn-%d" % n_turns
    record("event_msg", {"type": "task_started", "turn_id": turn,
                         "turn_attribution": {"turn_id": turn, "turn_trigger": None}})
    out = open(os.path.join(ctl, "shell-out"), "w+b")
    proc = subprocess.Popen(["sh", "-c", text[1:]], stdin=subprocess.DEVNULL, stdout=out, stderr=out)
    shell = {"proc": proc, "out": out, "command": text[1:].strip(), "began": int(time.time() * 1000)}
    events.write("shell %s %s\n" % (turn, text))


def shell_over(aborted):
    """What Codex 0.180.0 records: with the output, or as aborted. What was sent
    behind the command goes after it, or back into the composer."""
    global shell, turn, composer
    ran, shell, over, turn = shell, None, turn, None
    if aborted:
        ran["proc"].kill()
    code = ran["proc"].wait()
    ran["out"].seek(0)
    out = ran["out"].read().decode("utf-8", "replace")
    ran["out"].close()
    if aborted:
        code, out = -1, "command aborted by user"
    told = ("<user_shell_command>\n<command>\n%s\n</command>\n<result>\nExit code: %d\nOutput:\n%s\n</result>\n"
            "</user_shell_command>" % (ran["command"], code, out))
    entry = {"type": "message", "id": "msg-" + over, "role": "user",
             "content": [{"type": "input_text", "text": told}]}
    done = {"type": "CommandExecution", "id": "shell-" + over, "command": ["/usr/bin/zsh", "-lc", ran["command"]],
            "parsed_cmd": [{"type": "unknown", "cmd": ran["command"]}], "source": "user_shell",
            "status": "failed" if code else "completed", "aggregated_output": out, "exit_code": code}
    record("event_msg", {"type": "item_completed", "thread_id": session, "turn_id": over, "item": done,
                         "started_at_ms": ran["began"], "completed_at_ms": int(time.time() * 1000)})
    record("response_item", entry)
    if aborted:
        record("event_msg", {"type": "turn_aborted", "turn_id": over, "reason": "interrupted"})
    else:
        record("event_msg", {"type": "task_complete", "turn_id": over, "last_agent_message": None})
    events.write("%s %s\n" % ("interrupted" if aborted else "ran", over))
    sent = "\n".join(behind)
    del behind[:]
    if sent and aborted:
        composer = sent.encode("utf-8") + (b"\n" + composer if composer else b"")
        events.write("back %s\n" % sent)
    elif sent:
        submit(sent)


n_steered = 0


def steer(text):
    """Input submitted while a turn runs joins it (Codex 0.173)."""
    global n_steered
    n_steered += 1
    fire("UserPromptSubmit", {"turn_id": turn, "prompt": text, "permission_mode": "default"})
    record("response_item", {"type": "message", "id": "msg-steer-%d" % n_steered, "role": "user",
                             "content": [{"type": "input_text", "text": text}]})
    item(turn, {"type": "UserMessage", "id": "steer-%d" % n_steered,
                "content": [{"type": "text", "text": text, "text_elements": []}]})
    events.write("steered %s %s\n" % (turn, text))


def end(aborted):
    global turn
    if aborted:
        fire("Interrupt", {"turn_id": turn})
        record("event_msg", {"type": "turn_aborted", "turn_id": turn, "reason": "interrupted"})
        events.write("interrupted %s\n" % turn)
    else:
        n = turn.split("-")[1]
        item(turn, {"type": "AgentMessage", "id": "msg-%s" % n,
                    "content": [{"type": "Text", "text": "reply %s" % n}], "phase": "final_answer"})
        fire("Stop", {"turn_id": turn, "stop_hook_active": False, "last_assistant_message": "reply %s" % n})
        record("event_msg", {"type": "task_complete", "turn_id": turn, "last_agent_message": "reply %s" % n})
        events.write("completed %s\n" % turn)
    turn = None


def switch_model(name):
    with open(os.path.join(ctl, "model"), "w") as f:
        f.write(name + "\n")
    os.write(1, ("Set model to %s\r\n" % name).encode("utf-8"))
    events.write("model %s\n" % name)


# Codex 0.173's prompts an Enter would answer (its UI strings).
VIEWS = {
    "": "Question 1/1\r\nWhich one?\r\n\u203a 1. Red\r\n  2. Blue\r\n"
        "  3. None of the above\r\n     Optionally, add details in notes (tab)\r\n",
    "plan": "Implement this plan?\r\n\u203a 1. Yes, implement this plan\r\n"
            "  2. No, stay in Plan mode\r\n",
    "limits": "Approaching rate limits\r\n\u203a 1. Switch to another model now\r\n"
              "  2. Keep current model\r\n",
}
events.write("started\n")
os.write(1, b"READY\r\n")
START, END = b"\x1b[200~", b"\x1b[201~"
buf, composer = b"", b""
history, up, drawn = [], 0, None
pasted = {}  # what stands in the composer for a folded paste -> its text


def there(name):
    return os.path.exists(os.path.join(ctl, name))


def box_mode():
    try:
        return open(os.path.join(ctl, "box")).read().strip() or "works"
    except FileNotFoundError:
        return None


def draw():
    """The composer at the bottom, the cursor where the next letter goes."""
    global drawn
    if asking or box_mode() is None or drawn == (composer, bool(shell)):
        return
    drawn = (composer, bool(shell))
    text = composer.decode("utf-8", "replace").replace("\n", "\r\n  ")
    above = ("\u2022 Running %s\r\n\u25e6 Working (1s \u2022 esc to interrupt)\r\n" % shell["command"]
             if shell else "")
    if text.startswith("!"):
        # Shell mode.
        os.write(1, ("\x1b[2J\x1b[H%s! %s\r\n\r\n  Shell mode" % (above, text[1:])).encode("utf-8"))
        return
    hint = "\x1b[2mAsk Codex to do anything\x1b[22m"
    row = above.count("\r\n") + 1
    os.write(1, ("\x1b[2J\x1b[H%s\u203a %s\r\n\r\n  GPT-6.2 Sol low\x1b[%d;1H\u203a %s"
                 % (above, text or hint, row, text)).encode("utf-8"))


asks = {}
asking = False
while True:
    ready, _, _ = select.select([0], [], [], 0.02)
    if ready:
        data = os.read(0, 65536)
        if not data:
            break
        buf += data
    while buf:
        if buf.startswith(START):
            e = buf.find(END)
            if e < 0:
                break
            text = buf[len(START):e]
            buf = buf[e + len(END):]
            if box_mode() and len(text) > 1000:
                folded = b"[Pasted Content %d chars]" % len(text)
                pasted[folded], text = text, folded
            composer += text
        elif box_mode() and buf.startswith(b"\x1b[A"):
            buf, up = buf[3:], min(up + 1, len(history))
            composer = history[-up] if up else composer
        elif buf.startswith(b"\x1b"):
            if len(buf) > 1 and START.startswith(buf):
                break  # the rest of a paste start follows
            buf = buf[1:]
            if shell:
                shell_over(True)
            elif composer == b"!" and box_mode():
                composer = b""
            elif turn and not os.path.exists(os.path.join(ctl, "deaf")):
                end(True)
        elif buf[:1] == b"\x03":
            buf = buf[1:]
            if box_mode() == "stuck":
                continue
            events.write("emptied %s\n" % composer.decode("utf-8", "replace") if composer else "quit\n")
            if composer and box_mode() != "kept":
                history.append(composer)
            composer, up = b"", 0
        elif composer.startswith(b"!") and buf[:1] in (b"\x05", b"\x15", b"\x7f"):
            if buf[:1] == b"\x15":
                composer = b"!"
            elif buf[:1] == b"\x7f":
                composer = composer[:-1]
            buf = buf[1:]
        elif buf[:1] in (b"\r", b"\n"):
            buf = buf[1:]
            if composer.startswith(b"!") and there("untaken"):
                events.write("left %s\n" % composer.decode("utf-8", "replace"))
            elif composer.strip():
                bang = composer.startswith(b"!") and not there("as-message")
                for folded, whole in pasted.items():
                    composer = composer.replace(folded, whole)
                text = composer.decode("utf-8", "replace")
                history.append(composer)
                composer, up, pasted = b"", 0, {}
                if text == "/new":
                    new_session()
                    events.write("new %s\n" % session)
                elif text.startswith("/model "):
                    switch_model(text[len("/model "):])
                elif turn is None and box_mode() and bang and there("unrecorded"):
                    events.write("forgot %s\n" % text)
                elif turn is None and box_mode() and bang:
                    run_shell(text)
                elif shell:
                    behind.append(text)
                    events.write("queued %s\n" % text)
                elif turn is None:
                    submit(text)
                elif os.path.exists(os.path.join(ctl, "steer")):
                    steer(text)
        else:
            dialog = [n for n, a in asks.items() if a.get("dialog")]
            if dialog and turn and buf[:1] == b"y":
                n = dialog[0]
                asks[n]["dialog"] = False
                events.write("dialog %d allow\n" % n)
                allowed(n, asks[n]["request"])
            else:
                composer += buf[:1]
            buf = buf[1:]
        draw()
    draw()
    if os.path.exists(os.path.join(ctl, "exit")):
        break
    question = os.path.exists(os.path.join(ctl, "question"))
    if question != asking:
        asking = question
        if question:
            view = open(os.path.join(ctl, "question")).read().strip()
            os.write(1, VIEWS.get(view, VIEWS[""]).encode("utf-8"))
            events.write(("question %s" % view).strip() + "\n")
        else:
            os.write(1, b"\x1b[2J\x1b[H")
            events.write("answered\n")
    if shell and shell["proc"].poll() is not None:
        shell_over(False)
    complete = os.path.join(ctl, "complete")
    if turn and not shell and os.path.exists(complete):
        os.remove(complete)
        end(False)
    for name in sorted(os.listdir(ctl)):
        if name.startswith("ask-") and name.endswith(".json"):
            n = int(name[4:-5])
            if n in asks:
                continue
            request = json.load(open(os.path.join(ctl, name)))
            fire("PreToolUse", dict(request, turn_id=turn, tool_use_id="exec-%d" % n))
            command = commands("PermissionRequest")[0]
            proc = subprocess.Popen(["sh", "-c", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
            proc.stdin.write(json.dumps(payload("PermissionRequest", dict(request, turn_id=turn))).encode())
            proc.stdin.close()
            asks[n] = {"proc": proc, "request": request, "done": False}
            events.write("asked %d\n" % n)
    for n, ask in asks.items():
        if ask["done"] or ask["proc"].poll() is None:
            continue
        ask["done"] = True
        out = ask["proc"].stdout.read().decode("utf-8", "replace")
        behavior = "none"
        if out.strip():
            behavior = json.loads(out)["hookSpecificOutput"]["decision"].get("behavior", "none")
        events.write("answer %d %s\n" % (n, behavior))
        if behavior == "allow" and turn:
            allowed(n, ask["request"])
        elif behavior == "none" and turn:
            ask["dialog"] = True
fire("SessionEnd", {"reason": "other"})
