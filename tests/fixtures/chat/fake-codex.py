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
#   request-<n>.json  {questions, refused?}: a `request_user_input` call
#                  (call-<n>) of the running turn, as Codex 0.180 handles it:
#                  PreToolUse, then its view on the whole screen, which takes
#                  every key ("asks <n>", "key <n> <key>") until each question
#                  has its answer (PostToolUse, "told <n> <answers>") or an Esc
#                  interrupts the turn. `refused`: no view and no PostToolUse
#                  ("refused <n>")
#   hold           while it exists Codex hangs: it takes no key and draws
#                  nothing, and goes on with what was typed once it is gone
#   mark           while a view stands: the number of the option to mark, as if
#                  chosen by a key Atem didn't see
#   resolve        the view is given up without an answer
#   countdown      so many seconds after the question came it is given up, unless
#                  a key was pressed (without the file: 120, as Codex 0.180). Not
#                  in Plan mode
#   planning       turns begin in Plan mode
#   plan-<n>       the running turn ends with this plan ("planned <n>"), and
#                  Codex 0.180's "Implement this plan?" takes every key
#                  ("menu <n> <key>")
#   later-<n>.json {questions}: a `request_user_input_async` call (call-<n>) of
#                  the running turn, as Codex 0.180 handles it: its hooks, then
#                  its item, and the turn goes on ("later <n>"). The composer
#                  says how many are open, until the turn ends; Shift+Left opens
#                  the first one in its place (its look is from Codex's source),
#                  where Enter sends the marked choice as a message in Codex's
#                  own form, and Shift+Right goes back ("open <key>")
#   reply          the one it names ("call-<n> <place>") is answered with its
#                  first choice, as if there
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
# Its arguments: $FAKE_DIR/argv. What it saw, in $FAKE_DIR/events: "started", "new <session>",
# "prompt <turn> <text>", "model <name>", "emptied <text>", "quit",
# "completed <turn>", "interrupted <turn>", "asked <n>", "answer <n> <behavior>", "dialog <n> allow".
import json, os, re, select, subprocess, sys, textwrap, time, tty, uuid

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
with open(os.path.join(ctl, "argv"), "w") as f:
    json.dump(sys.argv[1:], f)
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


turn, n_turns, plans = None, 0, False


def allowed(n, request):
    fire("PostToolUse", dict(request, turn_id=turn, tool_use_id="exec-%d" % n, tool_response="ok"))
    item(turn, {"type": "CommandExecution", "id": "exec-%d" % n,
                "command": ["/bin/bash", "-lc", request["tool_input"]["command"]],
                "status": "completed", "aggregated_output": "ok", "exit_code": 0})


# The open questions Codex doesn't wait for: (id, title, choices).
later = []


def replied(text):
    """What a message answers is open no more."""
    later[:] = [q for q in later if json.dumps(q[0]) not in text]


def submit(text):
    global started, turn, n_turns, plans
    replied(text)
    if not started:
        started = True
        fire("SessionStart", {"source": "startup"})
    n_turns += 1
    turn = "turn-%d" % n_turns
    plans = os.path.exists(os.path.join(ctl, "planning"))
    record("event_msg", {"type": "task_started", "turn_id": turn,
                         "collaboration_mode_kind": "plan" if plans else "default",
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
    replied(text)
    n_steered += 1
    fire("UserPromptSubmit", {"turn_id": turn, "prompt": text, "permission_mode": "default"})
    record("response_item", {"type": "message", "id": "msg-steer-%d" % n_steered, "role": "user",
                             "content": [{"type": "input_text", "text": text}]})
    item(turn, {"type": "UserMessage", "id": "steer-%d" % n_steered,
                "content": [{"type": "text", "text": text, "text_elements": []}]})
    events.write("steered %s %s\n" % (turn, text))


def end(aborted):
    global turn
    later.clear()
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


def key_of(buf):
    """The first key of `buf`; None while the rest of its sequence is to come."""
    if buf[:2] not in (b"\x1b[", b"\x1bO"):
        return buf[:1]
    whole = re.match(rb"\x1b\[[0-?]*[@-~]|\x1bO.", buf)
    return whole and whole.group()


NOTES, SUBMIT = "tab to add notes", "enter to submit "


class View:
    """The view of a `request_user_input` call (codex-cli 0.180.0)."""

    def __init__(self, n, questions):
        self.n, self.questions, self.at = n, questions, 0
        self.marked = [0] * len(questions)
        self.notes = [None] * len(questions)
        self.given = [None] * len(questions)
        try:
            self.wait = float(open(os.path.join(ctl, "countdown")).read())
        except FileNotFoundError:
            self.wait = 120.0
        self.until = None if plans else time.time() + self.wait

    def labels(self):
        return [o["label"] for o in self.questions[self.at]["options"]] + ["None of the above"]

    def lines(self):
        wide = os.get_terminal_size(0).columns
        q, notes = self.questions[self.at], self.notes[self.at]
        of, open_ = len(self.questions), self.given.count(None)
        text = [l for t in q["question"].split("\n") for l in textwrap.wrap(t, wide - 4) or [""]]
        head = "Question %d/%d" % (self.at + 1, of) + (" (%d unanswered)" % open_ if open_ else "")
        left = self.until - time.time() if self.until else self.wait
        if left <= self.wait / 2:
            head += " \u00b7 auto-resolves in %ds" % left
        if len(text) > 8:
            head += " \u00b7 page 1/%d (\u2325pgup/\u2325pgdn)" % -(-len(text) // 8)
        out = [head] + text[:8] + [""]
        about = [o["description"] for o in q["options"]] + ["Optionally, add details in notes (tab)"]
        column = min(max(map(len, self.labels())) + 7, (wide - 4) * 7 // 10)
        for i, (label, more) in enumerate(zip(self.labels(), about)):
            left = textwrap.wrap(label, column - 7)
            right = textwrap.wrap(more, wide - 4 - column)
            for k in range(max(len(left), len(right))):
                mark = ("\u203a " if i == self.marked[self.at] else "  ") + "%d. " % (i + 1) if k == 0 else " " * 5
                row = mark + (left[k] if k < len(left) else "")
                out.append(row.ljust(column) + right[k] if k < len(right) else row)
        out.append("")
        if notes is not None:
            shown = notes if len(notes) <= 1000 else "[Pasted Content %d chars]" % len(notes)
            rows = [l for t in shown.split("\n") for l in textwrap.wrap(t, wide - 6) or [""]]
            rows = rows[-6:]
            rule = "\u2500" * (wide - 4)
            out += [rule, "\u203a " + rows[0]] + ["  " + r for r in rows[1:]] + [rule, ""]
        last = of > 1 and self.at + 1 == of
        tips = ["tab or esc to clear notes"] if notes is not None else [NOTES]
        tips += [SUBMIT + ("all" if last else "answer")]
        if notes is None:
            tips += ["\u2190/\u2192 to navigate questions"] * (of > 1) + ["esc to interrupt"]
        row = ""
        for tip in tips:
            if row and len(row) + 3 + len(tip) > wide - 4:
                out.append(row)
                row = ""
            row += (" | " if row else "") + tip
        return [("  " + l).rstrip() for l in out + [row]]

    def give(self):
        given = [self.labels()[self.marked[self.at]]]
        if (self.notes[self.at] or "").strip():
            given.append("user_note: " + self.notes[self.at].strip())
        self.given[self.at] = given
        if self.at + 1 < len(self.questions):
            self.at += 1
        elif None not in self.given:
            self.tell({q["id"]: {"answers": g} for q, g in zip(self.questions, self.given)})

    def tell(self, answers):
        global view
        view = None
        fire("PostToolUse", {"turn_id": turn, "tool_name": "request_user_input",
                             "tool_use_id": "call-%d" % self.n,
                             "tool_input": {"questions": self.questions},
                             "tool_response": json.dumps({"answers": answers})})
        events.write("told %d %s\n" % (self.n, json.dumps(answers)))

    def take(self, buf):
        """One key or paste at the front of `buf`; what is left."""
        global view
        if buf.startswith(START):
            e = buf.find(END)
            if e < 0:
                return None
            text, rest = buf[len(START):e].decode("utf-8", "replace"), buf[e + len(END):]
            self.until = None
            self.notes[self.at] = (self.notes[self.at] or "") + text
            events.write("key %d paste %s\n" % (self.n, json.dumps(text)))
            return rest
        key = key_of(buf)
        if key is None:
            return None
        rest, count = buf[len(key):], len(self.labels())
        self.until = None
        events.write("key %d %r\n" % (self.n, key.decode("latin-1")))
        step = {b"\x1b[A": -1, b"\x1b[B": 1}.get(key)
        page = {b"\x1b[5~": -1, b"\x1b[6~": 1}.get(key)
        if step:
            self.marked[self.at] = (self.marked[self.at] + step) % count
        elif page:
            self.at = (self.at + page) % len(self.questions)
        elif len(key) > 1:
            pass
        elif key == b"\x03" and self.notes[self.at]:
            self.notes[self.at] = ""
        elif key == b"\x03":
            view = None
            end(True)
        elif key == b"\x1b" and self.notes[self.at] is not None:
            self.notes[self.at] = None
        elif key == b"\x1b":
            view = None
            end(True)
        elif key == b"\r":
            self.give()
        elif key == b"\t":
            self.notes[self.at] = "" if self.notes[self.at] is None else None
        elif self.notes[self.at] is not None:
            self.notes[self.at] += key.decode("latin-1")
        elif key.isdigit() and 1 <= int(key) <= count:
            self.marked[self.at] = int(key) - 1
            self.give()
        return rest


class Menu:
    """What follows a plan (codex-cli 0.180.0)."""

    CHOICES = [("Yes, implement this plan", "Switch to Default and start coding"),
               ("Yes, clear context and implement", "Fresh thread with this plan"),
               ("No, stay in Plan mode", "Continue planning with the model")]

    def __init__(self, n):
        self.n, self.marked = n, 0

    def lines(self):
        out = ["  Implement this plan?", "", ""]
        for i, (name, about) in enumerate(self.CHOICES):
            row = "%s %d. %s" % ("\u203a" if i == self.marked else " ", i + 1, name)
            room = os.get_terminal_size(0).columns - 41
            right = textwrap.wrap(about, room) if room > 10 else []
            out += [row.ljust(39) + right[0] if right else row] + [" " * 39 + r for r in right[1:]]
        return out + ["", "  enter select \u00b7 esc back"]

    def choose(self, i):
        global view
        view = None
        if i == 1:
            new_session()
            events.write("new %s\n" % session)
        if i < 2:
            submit("Implement the plan.")

    def take(self, buf):
        if buf.startswith(START):
            e = buf.find(END)
            return None if e < 0 else buf[e + len(END):]
        if len(buf) > 1 and START.startswith(buf):
            return None
        step = {b"\x1b[A": -1, b"\x1b[B": 1}.get(buf[:3])
        key, rest = (buf[:3], buf[3:]) if step else (buf[:1], buf[1:])
        events.write("menu %d %r\n" % (self.n, key.decode("latin-1")))
        if step:
            self.marked = (self.marked + step) % 3
        elif key == b"\x1b":
            self.choose(2)
        elif key == b"\r":
            self.choose(self.marked)
        elif key in (b"1", b"2", b"3"):
            self.choose(int(key) - 1)
        return rest


class Later:
    """An open question Codex doesn't wait for (codex-cli 0.180.0's source)."""

    def __init__(self):
        self.marked = 0

    def lines(self):
        _, title, choices = later[0]
        out = ["\u2022 Queued follow-up inputs", ""] + ["  1 of %d" % len(later)] * (len(later) > 1)
        out += ["  " + title, ""]
        for i, choice in enumerate(choices + ["Other"]):
            out.append("  %s %d. %s" % ("\u203a" if i == self.marked else " ", i + 1, choice))
        return out + ["", "  enter submit   ctrl+] skip   shift+\u2192 main prompt"]

    def take(self, buf):
        global view
        if buf.startswith(START):
            e = buf.find(END)
            if e < 0:
                return None
            events.write("open paste %s\n" % json.dumps(buf[len(START):e].decode("utf-8", "replace")))
            return buf[e + len(END):]
        for keys in (b"\x1b[1;2C", b"\x1b[B"):
            if buf.startswith(keys):
                break
            if keys.startswith(buf):
                return None
        else:
            keys = buf[:1]
        events.write("open %r\n" % keys.decode("latin-1"))
        if keys == b"\x1b[B":
            self.marked += 1
        elif keys == b"\x1b[1;2C":
            view = None
        elif keys == b"\r":
            view = None
            reply(later[0], self.marked)
        return buf[len(keys):]


def reply(question, at):
    """An open question gets its choice `at`."""
    which, title, choices = question
    text = json.dumps([{"answer": choices[at], "question": title, "questionItemId": which}])
    text = "<send_user_message_question_reply>\n%s\n</send_user_message_question_reply>" % text
    steer(text) if turn else submit(text)


def asked_later(n, questions):
    call = {"turn_id": turn, "tool_name": "request_user_input_async", "tool_use_id": "call-%d" % n,
            "tool_input": {"questions": questions}}
    fire("PreToolUse", call)
    fire("PostToolUse", dict(call, tool_response={"accepted": True}))
    said = ["\n- ".join([q["title"]] + (q["options"] or [])) for q in questions]
    item(turn, {"type": "AgentMessage", "id": "call-%d" % n, "phase": "final_answer", "delivery": "async",
                "content": [{"type": "Text", "text": "\n\n".join(said)}], "questions": questions})
    for at, q in enumerate(questions):
        which = json.dumps(["request_user_input_async", "call-%d" % n, at], separators=(",", ":"))
        later.append((which, q["title"], q["options"] or []))
    events.write("later %d\n" % n)


def planned(n, text):
    global turn, view
    item(turn, {"type": "Plan", "id": "plan-%d" % n, "text": text})
    fire("Stop", {"turn_id": turn, "stop_hook_active": False, "last_assistant_message": None})
    record("event_msg", {"type": "task_complete", "turn_id": turn, "last_agent_message": None})
    events.write("planned %d\n" % n)
    turn, view = None, Menu(n)


view = None


def draw():
    """The composer at the bottom, between the rules Codex draws in a terminal
    whose colors it doesn't know, the cursor where the next letter goes."""
    global drawn
    if view:
        drawn = None
        shown = "\r\n".join(["", ""] + view.lines())
        if shown != view.__dict__.get("shown"):
            view.shown = shown
            os.write(1, ("\x1b[2J\x1b[H" + shown).encode("utf-8"))
        return
    if asking or box_mode() is None or drawn == (composer, len(later), bool(shell)):
        return
    drawn = (composer, len(later), bool(shell))
    over = []
    if shell:
        over += ["\u2022 Running %s" % shell["command"], "\u25e6 Working (1s \u2022 esc to interrupt)"]
    if later:
        over += ["\u2022 Queued follow-up inputs", "  ? %d questions" % len(later), "    shift+\u2190 to answer"]
    rule = "\u2500" * 40
    over += [rule]
    above = "".join(l + "\r\n" for l in over)
    text = composer.decode("utf-8", "replace").replace("\n", "\r\n  ")
    if text.startswith("!"):
        # Shell mode.
        os.write(1, ("\x1b[2J\x1b[H%s! %s\r\n%s\r\n  Shell mode" % (above, text[1:], rule)).encode("utf-8"))
        return
    hint = "\x1b[2mAsk Codex to do anything\x1b[22m"
    os.write(1, ("\x1b[2J\x1b[H%s\u203a %s\r\n%s\r\n  GPT-6.2 Sol low\x1b[%d;1H\u203a %s"
                 % (above, text or hint, rule, len(over) + 1, text)).encode("utf-8"))


asks = {}
asking = False
requested = set()
while True:
    ready, _, _ = select.select([0], [], [], 0.02)
    if ready:
        data = os.read(0, 65536)
        if not data:
            break
        buf += data
    held = os.path.exists(os.path.join(ctl, "hold"))
    while buf and not held:
        if view:
            rest = view.take(buf)
            if rest is None:
                break
            buf = rest
            if view is None and box_mode() is None:
                os.write(1, b"\x1b[2J\x1b[H\xe2\x80\xba \r\n")
        elif buf.startswith(START):
            e = buf.find(END)
            if e < 0:
                break
            text = buf[len(START):e]
            buf = buf[e + len(END):]
            if box_mode() and len(text) > 1000:
                folded = b"[Pasted Content %d chars]" % len(text)
                pasted[folded], text = text, folded
            composer += text
        elif later and buf.startswith(b"\x1b[1;2D"):
            buf, view = buf[6:], Later()
        elif box_mode() and buf.startswith(b"\x1b[A"):
            buf, up = buf[3:], min(up + 1, len(history))
            composer = history[-up] if up else composer
        elif function := re.match(rb"\x1b\[[0-9;]+~", buf):
            buf = buf[function.end():]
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
    if not held:
        draw()
    if os.path.exists(os.path.join(ctl, "exit")):
        break
    question = os.path.exists(os.path.join(ctl, "question"))
    if question != asking:
        asking = question
        if question:
            which = open(os.path.join(ctl, "question")).read().strip()
            os.write(1, VIEWS.get(which, VIEWS[""]).encode("utf-8"))
            events.write(("question %s" % which).strip() + "\n")
        else:
            os.write(1, b"\x1b[2J\x1b[H")
            events.write("answered\n")
    for name in sorted(os.listdir(ctl)):
        if turn and not view and name.startswith("request-") and name.endswith(".json") and name not in requested:
            requested.add(name)
            n, given = int(name[8:-5]), json.load(open(os.path.join(ctl, name)))
            fire("PreToolUse", {"turn_id": turn, "tool_name": "request_user_input", "tool_use_id": "call-%d" % n,
                                "tool_input": {"questions": given["questions"]}})
            if given.get("refused"):
                events.write("refused %d\n" % n)
            else:
                view = View(n, given["questions"])
                events.write("asks %d\n" % n)
        if turn and name.startswith("later-") and name not in requested:
            requested.add(name)
            asked_later(int(name[6:-5]), json.load(open(os.path.join(ctl, name)))["questions"])
        if turn and not view and name.startswith("plan-") and name not in requested:
            requested.add(name)
            planned(int(name[5:]), open(os.path.join(ctl, name)).read())
    mark, resolve = os.path.join(ctl, "mark"), os.path.join(ctl, "resolve")
    if view and os.path.exists(mark):
        view.marked[view.at] = int(open(mark).read()) - 1
        os.remove(mark)
    gone = isinstance(view, View) and not held and view.until and time.time() >= view.until
    if gone or view and os.path.exists(resolve):
        if not gone:
            os.remove(resolve)
        view.tell({})
        os.write(1, b"\x1b[2J\x1b[H\xe2\x80\xba \r\n")
    if os.path.exists(os.path.join(ctl, "reply")):
        named = open(os.path.join(ctl, "reply")).read().split()
        os.remove(os.path.join(ctl, "reply"))
        reply(next(q for q in later if [str(v) for v in json.loads(q[0])[1:]] == named), 0)
    if shell and shell["proc"].poll() is not None:
        shell_over(False)
    complete = os.path.join(ctl, "complete")
    if turn and not view and not shell and os.path.exists(complete):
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
