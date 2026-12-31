#!/usr/bin/python3 -I
# Stand-in for Claude Code and Codex in Atem's approval tests. It runs the
# REAL PermissionRequest hook command it was given -- Claude: from the
# --settings file Atem wrote; Codex: $FAKE_CODEX_HOOK, the command Atem
# merges into ~/.codex/hooks.json -- and acts on the hook's answer the way the
# agent does.
#
# Control files in $FAKE_DIR (written by the test):
#   ask-<n>.json        a tool call needing permission ({tool_name, tool_input,
#                       permission_suggestions?, quiet?, agent_id?}): the hook
#                       runs with it (quiet: no tool_use entry in the
#                       transcript, so a chat the shared fixtures model gets no
#                       extra message; agent_id: a background agent asks, whose
#                       dialog, beside `box`, comes only when the hook ended
#                       without an answer, as Claude Code 2.1.358's)
#                       An AskUserQuestion or an ExitPlanMode asks as Claude
#                       Code 2.1.358 does: a yes without `updatedInput` leaves
#                       it open ("bare <n>"), its PostToolUse has the answers (a
#                       plan's an empty input), a no has none
#   terminal-yes-<n>    the user allows it in the agent's own dialog (Claude:
#                       the tool runs, PostToolUse fires; a question's first
#                       options are chosen)
#   terminal-no-<n>     the user refuses it in the dialog with words of their own
#                       (Claude writes its rejection tool_result; the turn and
#                       the hook go on)
#   terminal-esc-<n>    the user presses Esc there, or a plain no: Claude ends the
#                       hook, too ("escaped <n>"), and the turn is interrupted
#   kill-<n>            the hook is killed (the prompt was interrupted)
#   stop-<n>            the hook is stopped (SIGSTOP): it never takes a decision
#   exit                the agent exits
#   interrupt           the current turn ends interrupted, as after an Esc
#                       (its "[Request interrupted by user]" entry)
#   transcript-<n>.jsonl  transcript entries (one JSON object per line), appended
#                       to the transcript as they are, in order of n from 1, with
#                       no hook: what a conversation already held, or content
#                       arriving that the shared fixtures name (event
#                       "transcribed <n>")
#   trust               there at the start: it asks first whether to trust the
#                       folder, and its session starts at an Enter
#   typed               the next line typed, up to its Enter, is a prompt; the
#                       file goes as it is taken
#   run-<n>.json        {argv}: run as its own child, to its end (run-<n>.out)
#   hold-prompt         while it exists, a prompt that reached the terminal
#                       isn't taken: no hook, no transcript entry
#   queue               Claude Code 2.1.302's queue (its content "tool", the
#                       default, or "text"): a paste while a turn runs is no
#                       new turn; its UserPromptSubmit fires at once (its
#                       prompt_id the running turn's) with a queue-operation
#                       enqueue line ("queued <text>"). When the running turn
#                       completes, "tool" input was taken at a tool boundary:
#                       a queue-operation remove and a queued_command
#                       attachment in that turn, before its end; "text" input
#                       waits for the end, then is a user entry of its own
#                       (promptSource "queued", no hook), the next turn
#                       ("dequeued <turn> <text>")
#   question-<n>        Claude's AskUserQuestion: its PreToolUse fires and its
#                       selector is drawn ("question <n>"); answer-<n> ends
#                       the call (PostToolUse, the screen cleared; "answered
#                       <n>"); beside `box` it takes the keys typed meanwhile
#                       ("into the question <keys>")
#   box                 there at the start: it draws Claude Code 2.1.357's input
#                       box, and a prompt that starts with "/" is a command of
#                       its own, logged as Claude logs it: /context prints
#                       ("printed <text>"); /config opens a menu two Escapes
#                       deep ("menu 2"), also during a turn; /hello starts a
#                       turn; /clear starts another conversation; /exit ends
#                       the agent; /stuck stays
#                       in the box, as an unknown one does in Codex, until
#                       Ctrl+E and Ctrl+U ("emptied"); any other is unknown
#                       ("unknown <text>"). All but /config, /exit and
#                       /stuck wait for a running turn's end, recorded as
#                       Claude's queue is. What is typed while a menu is
#                       open goes into it ("into the menu <text>"). Ctrl+O
#                       opens a view one Escape deep ("view"). An Escape
#                       closes one level of the menu ("menu <levels left>"),
#                       else interrupts the running turn, else opens the
#                       rewind menu ("rewind"); while a file `deaf` exists, a
#                       menu takes no Escape. What `ask-<n>` asks stands in the
#                       box's place until it is answered, by the hook or here,
#                       and what is pasted meanwhile goes into it ("into the
#                       question <text>")
#                       A prompt that starts with "!" is a shell command, as in
#                       Claude Code 2.1.358 (captured): it runs in `sh`
#                       ("shell <text>"), with "esc to interrupt" under the box;
#                       nothing is recorded before it is over ("ran <text>"),
#                       then the command, its output, and the turn goes on to its
#                       answer. During a turn it waits for its end. An Escape
#                       ends it, nothing is recorded, and its text is back in the
#                       box, in shell mode ("stopped <text>"), and under it what
#                       was queued meanwhile; a paste joins it
#                       A "!" typed into the empty box turns shell mode on, and
#                       what is typed or pasted then joins it. An Escape turns it
#                       off while the box is empty. Ctrl+U empties the row the
#                       cursor stands on, a Backspace takes one character or a
#                       line's end, and then the sign ("emptied")
#                       A paste of more than 1,000 characters is folded: a "!" in
#                       it turns nothing on, and with its Enter it goes whole. A
#                       "\" before an Enter makes that another line ("another
#                       line <text>")
#   untaken             beside `box`: a "!" prompt stays in the box, its Enter
#                       not taken ("left <text>"); "row": with one more line
#   hold-sign           beside `box`: while it exists, a "!" typed isn't read;
#                       "draws": it draws all the same
#   hold-stop           beside `box`: while it exists, an Escape that ends a "!"
#                       command isn't read
#   undrawn             beside `box`: while it exists, nothing is drawn
#   narrow              beside `box`: a dialog's longest line is broken in two
#   said                beside `box`: what the conversation shows above the box or
#                       a dialog
#   stash               beside `box`: keys typed go into the box, and an Enter
#                       there sends it ("typed <text>"). A "/" line has the list of commands on
#                       the box, over the row that says "draft stashed". Ctrl+S sets its text aside ("stashed
#                       <text>", "draft stashed" above the box), or brings one
#                       back into an empty box; after a prompt was sent, pasted
#                       or typed, the text comes back by itself, but for a "!" or "/" line. While
#                       the file says "stuck", Ctrl+S does nothing; "kept", the
#                       text never comes back; "late", it does so 2 s after the
#                       prompt
# What it saw, in $FAKE_DIR: argv (its arguments, a JSON list), input (every
# byte its terminal delivered),
# events (one line per thing it did: "started", "input <bytes>", "asked <n>", "answer <n>
# <allow|deny|none> <message>", "ran <n>", "refused <n>", "completed <turn>", "interrupted <turn>",
# "winch", "signal <n> worker_alive=<bool>"), answer-<n>.json (the hook's raw
# output).
# With --settings each bracketed paste is a prompt (chat hooks and a
# transcript as Claude Code writes them); a turn ends when $FAKE_DIR/complete
# appears, its last assistant message the text "done", or, when the file holds
# a JSON list, that list as the message's content blocks (as Claude writes
# them: [] or tool_use blocks only for a turn without text); a JSON string is
# an API error's message, which ends the turn in its place. Signed out ($FAKE_AUTH_STATUS=signed_out) it answers each prompt at
# once with Claude Code's "Not logged in · Please run /login" ("signed_out
# <turn>"). A typed "/model <name>" line switches the model: "Set model to
# <name>" on the screen, the name in $FAKE_DIR/model, "model <name>".
import json, os, select, signal, subprocess, sys, time, tty

# `auth status --json` (Claude Code) and `login status` (Codex) are answered
# first, as the real CLIs answer them (Claude Code 2.1.346, Codex CLI
# 0.177.3), by $FAKE_AUTH_STATUS: signed_in (default), signed_out, key,
# third_party (Codex: a key), or hang (sleeps past Atem's 15 s timeout); the
# content of $FAKE_AUTH_FILE instead, when that file exists. The logins are
# chat/fake-claude.sh's and chat/fake-codex.py's: `auth login
# --claudeai|--console|--sso` (its link, then $FAKE_LOGIN_CODE, default
# fake-code, signs in) and `login --device-auth` (its link and user code, then
# $FAKE_LOGIN_APPROVE when set); a success writes signed_in to $FAKE_AUTH_FILE.
# With $FAKE_LOGIN_CODES set, the Claude login appends each line it read to
# that file, waiting a second after the first for any more.
CLAUDE_STATUS = {
    "signed_in": {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty",
                  "email": "dev@example.com", "orgId": "00000000-0000-0000-0000-000000000000",
                  "orgName": "Example", "subscriptionType": "max"},
    "signed_out": {"loggedIn": False, "authMethod": "none", "apiProvider": "firstParty"},
    "key": {"loggedIn": True, "authMethod": "api_key", "apiProvider": "firstParty",
            "apiKeySource": "ANTHROPIC_API_KEY"},
    "third_party": {"loggedIn": True, "authMethod": "third_party", "apiProvider": "bedrock"},
}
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
def signed_in():
    if os.environ.get("FAKE_AUTH_FILE"):
        with open(os.environ["FAKE_AUTH_FILE"], "w") as f:
            f.write("signed_in\n")
def answer_login(argv):
    if argv[:2] == ["auth", "login"]:
        if argv[2:3] not in (["--claudeai"], ["--console"], ["--sso"]):
            print("error: unknown option", file=sys.stderr)
            sys.exit(1)
        domain = os.environ.get("FAKE_LOGIN_DOMAIN", "claude.ai")
        url = "https://" + domain + "/oauth/authorize?code=true&client_id=fake&state=fake-state"
        short = "https://" + domain + "/oauth/authorize?code=true..."
        print("Opening browser to sign in...\n"
              "\033[2mBrowser did not open? Use the url below to sign in:\033[22m\n\n"
              "\033]8;;" + url + "\033\\\033[36m" + short + "\033[39m\033]8;;\033\\\n",
              flush=True)
        sys.stdout.write("Paste code here if prompted > ")
        sys.stdout.flush()
        code = sys.stdin.readline().rstrip("\r\n")
        codes = os.environ.get("FAKE_LOGIN_CODES")
        if codes:
            read = [code]
            deadline = time.time() + 1.0
            while time.time() < deadline:
                ready, _, _ = select.select([0], [], [], max(0.0, deadline - time.time()))
                if not ready:
                    break
                more = os.read(0, 4096)
                if not more:
                    break
                read.extend(l for l in more.decode("utf-8", "replace").splitlines() if l)
            with open(codes, "a") as f:
                f.write("".join(line + "\n" for line in read))
        if code == os.environ.get("FAKE_LOGIN_CODE", "fake-code"):
            signed_in()
            print("\nLogin successful.", flush=True)
            sys.exit(0)
        print("\nOAuth error: Invalid code", flush=True)
        sys.exit(1)
    if argv[:2] == ["login", "--device-auth"]:
        print("\nFollow these steps to sign in with ChatGPT using device code authorization:\n\n"
              "1. Open this link in your browser and sign in to your account\n"
              "   https://auth.openai.com/codex/device\n\n"
              "2. Enter this one-time code (expires in 15 minutes)\n"
              "   " + os.environ.get("FAKE_LOGIN_USER_CODE", "FAKE-12345") + "\n",
              flush=True)
        approve = os.environ.get("FAKE_LOGIN_APPROVE")
        deadline = time.time() + 600
        while approve and not os.path.exists(approve) and time.time() < deadline:
            time.sleep(0.05)
        if approve and not os.path.exists(approve):
            sys.exit(1)
        signed_in()
        print("Successfully logged in", flush=True)
        sys.exit(0)
answer_login(sys.argv[1:])
def answer_auth_status(argv):
    claude = argv[:2] == ["auth", "status"]
    if not claude and argv[:2] != ["login", "status"]:
        return
    state = fake_auth()
    if state == "hang":
        time.sleep(60)
        sys.exit(1)
    if claude:
        status = CLAUDE_STATUS.get(state, CLAUDE_STATUS["signed_in"])
        print(json.dumps(status, indent=2))
        sys.exit(0 if status["loggedIn"] else 1)
    print(CODEX_STATUS.get(state, CODEX_STATUS["signed_in"]), file=sys.stderr)
    sys.exit(1 if state == "signed_out" else 0)
answer_auth_status(sys.argv[1:])

args = sys.argv[1:]
settings = session = None
i = 0
while i < len(args):
    if args[i] == "--settings":
        settings = args[i + 1]; i += 1
    elif args[i] == "--session-id":
        session = args[i + 1]; i += 1
    i += 1
ctl = os.environ["FAKE_DIR"]
os.makedirs(ctl, exist_ok=True)
with open(os.path.join(ctl, "argv"), "w") as f:
    json.dump(args, f)
log_in = open(os.path.join(ctl, "input"), "ab", buffering=0)
class Events:
    """One write(2) per line: a signal handler writes here too, and a Python
    file refuses a write inside another."""
    fd = os.open(os.path.join(ctl, "events"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o666)
    def write(self, line):
        os.write(self.fd, line.encode("utf-8", "replace"))
events = Events()
parent = os.getppid()
asks = {}  # n -> {"proc", "request", "done"}
def end_hooks():
    """Hooks still running end with the agent, as Claude and Codex end
    theirs: a stopped one (stop-<n>) is woken to take its SIGTERM, never left
    stopped behind."""
    for ask in asks.values():
        if ask["proc"].poll() is None:
            for sig in (signal.SIGTERM, signal.SIGCONT):
                try:
                    ask["proc"].send_signal(sig)
                except Exception:
                    pass
def worker_alive():
    """Whether the worker runs. One that was killed closes the terminal as it
    ends and stays the parent until it is gone: Linux marks it as ending
    (PF_EXITING) before that."""
    if os.getppid() != parent:
        return False
    try:
        with open("/proc/%d/stat" % parent) as f:
            flags = int(f.read().rpartition(")")[2].split()[6])
    except FileNotFoundError:
        return not os.path.exists("/proc/self")
    return not flags & 0x4
def ended(signum, frame):
    time.sleep(0.1)
    events.write("signal %d worker_alive=%s\n" % (signum, worker_alive()))
    end_hooks()
    os._exit(0)
signal.signal(signal.SIGHUP, ended)
signal.signal(signal.SIGTERM, ended)
signal.signal(signal.SIGWINCH, lambda signum, frame: events.write("winch\n"))
try:
    tty.setraw(0)
except Exception:
    pass

hooks = json.load(open(settings))["hooks"] if settings else {}
def commands(event):
    return [h["command"] for group in hooks.get(event, []) for h in group["hooks"]]
permission = commands("PermissionRequest")[0] if settings else os.environ.get("FAKE_CODEX_HOOK")
session = session or "fake-session"
transcript = None
if settings:
    transcript = os.path.join(os.path.dirname(os.path.dirname(settings)), "transcripts", session + ".jsonl")
    os.makedirs(os.path.dirname(transcript), exist_ok=True)
    open(transcript, "a").close()

def fire(event, payload):
    payload = dict(payload, hook_event_name=event, session_id=session)
    for command in commands(event):
        subprocess.run(["sh", "-c", command], input=json.dumps(payload).encode(), check=False)

def log(record):
    if transcript:
        now = time.time()
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".%03dZ" % (int(now * 1000) % 1000)
        record.setdefault("timestamp", stamp)
        with open(transcript, "a") as f:
            f.write(json.dumps(record) + "\n")

REJECTED = ("The user doesn't want to proceed with this tool use. The tool use was rejected "
            "(eg. if it was a file edit, the new_string was NOT written to the file). STOP what "
            "you are doing and wait for the user to tell you how to proceed.")

def tool_result(n, text, error):
    log({"type": "user", "uuid": "r-%d" % n, "promptId": turn_id(),
         "message": {"role": "user", "content": [
             {"type": "tool_result", "tool_use_id": "toolu-%d" % n, "content": text, "is_error": error}]}})

turns, n_turns = [], 0
def turn_id():
    return turns[0] if turns else "turn-0"

if os.path.exists(os.path.join(ctl, "trust")):
    os.write(1, b"Trust this folder?\r\n  1. No, exit\r\n  2. Yes, I trust this folder\r\n")
    while not (data := os.read(0, 65536)).endswith(b"\r"):
        log_in.write(data)
    log_in.write(data)
fire("SessionStart", {"transcript_path": transcript, "source": "startup"})
events.write("started\n")
os.write(1, b"READY\r\n")

def answered(n, ask):
    """The hook ended: what it answered, and what the agent does about it."""
    if ask["done"] or ask["proc"].poll() is None:
        return
    request = ask["request"]
    tool = {"tool_name": request["tool_name"], "tool_input": request["tool_input"]}
    ask["done"] = True
    out = ask["proc"].stdout.read().decode("utf-8", "replace")
    with open(os.path.join(ctl, "answer-%d.json" % n), "w") as f:
        f.write(out)
    decision = {}
    if out.strip():
        decision = json.loads(out)["hookSpecificOutput"]["decision"]
    behavior = decision.get("behavior", "none")
    message = decision.get("message", "")
    events.write("answer %d %s %s\n" % (n, behavior, message))
    if boxed and "agent_id" in request and behavior == "none":
        dialogs.append(n)
        draw()
    if boxed and n not in dialogs:
        return  # answered here meanwhile
    if behavior == "allow" and request["tool_name"] in ASKING:
        if "updatedInput" not in decision:
            events.write("bare %d\n" % n)
            return
        asked_and_answered(n, request, decision["updatedInput"])
    elif behavior == "allow":
        fire("PostToolUse", dict(tool, tool_response={"stdout": "ok"}))
        tool_result(n, "ok", False)
    elif behavior == "deny":
        # Claude Code writes the hook's message as it is (checked live).
        tool_result(n, message, True)
    if behavior != "none":
        dialog_gone(n)

ASKING = ("AskUserQuestion", "ExitPlanMode")
dialogs = []  # the asks whose dialog is up (with `box`), the first one drawn
def dialog_gone(n):
    if n in dialogs:
        dialogs.remove(n)
        draw()
def asked_and_answered(n, request, given):
    """A question or a plan that has its answer, as Claude Code 2.1.358 tells."""
    question = request["tool_name"] == "AskUserQuestion"
    fire("PostToolUse", {"tool_name": request["tool_name"], "tool_use_id": "toolu-%d" % n,
                         "tool_input": given if question else {}, "tool_response": given})
    tool_result(n, json.dumps(given.get("answers", "ok"), ensure_ascii=False), False)
def dialog_lines(request):
    """What Claude Code 2.1.358 shows, in fewer lines."""
    given = request["tool_input"]
    end = "\r\n  " if os.path.exists(os.path.join(ctl, "narrow")) else " "
    if request["tool_name"] == "AskUserQuestion":
        first = given["questions"][0]
        rows = ["  %d. %s" % (i + 1, o["label"]) for i, o in enumerate(first["options"])]
        return ["  Ask", "  " + first["question"]] + rows + [
            "  %d. Type something else" % (len(rows) + 1),
            "  \u2191/\u2193 to navigate \u00b7 enter to select \u00b7 esc to" + end + "cancel"]
    if request["tool_name"] == "ExitPlanMode":
        return ["  Here is Claude's plan:"] + given["plan"].split("\n") + [
            "  Would you like to proceed?", "  1. Yes, and use auto mode",
            "  2. Yes, manually approve edits", "  3. Tell Claude what to change"]
    asker = " \u00b7 from the" + end + "general-purpose agent" if "agent_id" in request else ""
    return ["  Bash command" + asker, "  " + given.get("command", ""), "  Do you want to proceed?",
            "  1. Yes", "  4. No", "  tab to amend \u00b7 esc to cancel"]

SIGNED_OUT = "Not logged in \u00b7 Please run /login"
def api_error(turn, text):
    """Claude Code 2.1.x's synthetic API error message, which ends the turn
    (its hook StopFailure, in place of Stop)."""
    os.write(1, (text + "\r\n").encode("utf-8"))
    log({"type": "assistant", "uuid": "a-" + turn, "promptId": turn, "isApiErrorMessage": True,
         "message": {"id": "msg-" + turn, "model": "<synthetic>", "role": "assistant",
                     "content": [{"type": "text", "text": text}], "stop_reason": "stop_sequence"}})
    fire("StopFailure", {"error": "unknown", "last_assistant_message": text})
def signed_out(turn):
    """Claude Code without a login: no model call."""
    api_error(turn, SIGNED_OUT)
    events.write("signed_out %s\n" % turn)

boxed = os.path.exists(os.path.join(ctl, "box"))
menu, in_box, later_commands = 0, "", []
queued = []  # (text, stamp, mode) of input Claude queued during the turn
stashed = ""
returns_at = None
def stash_mode():
    try:
        return open(os.path.join(ctl, "stash")).read().strip() or "works"
    except FileNotFoundError:
        return None
def box_keys(data):
    """Keys typed into the box, one after the other."""
    global in_box, stashed, returns_at
    text = data.decode("utf-8", "replace")
    if menu or not all(c.isprintable() or c in "\r\x13\x7f" for c in text):
        return False
    for c in text:
        if c == "\r" and in_box:
            line, in_box = in_box, ""
            text_taken()
            events.write("typed %s\n" % line)
            (run_shell if line.startswith("!") else begin_turn)(line)
        elif c == "\x7f":
            in_box = in_box[:-1]
        elif c == "\x13" and stash_mode() != "stuck":
            if in_box:
                events.write("stashed %s\n" % in_box)
                in_box, stashed = "", in_box
            elif stash_mode() != "kept":
                in_box, stashed, returns_at = stashed, "", None
        elif c.isprintable():
            in_box += c
    draw()
    return True
def text_taken():
    """A prompt was sent: a text set aside comes back."""
    global returns_at
    if stashed and stashed[0] not in "!/" and stash_mode() != "kept":
        returns_at = time.time() + (2 if stash_mode() == "late" else 0)
        text_returns()
def text_returns():
    global in_box, stashed, returns_at
    if returns_at and time.time() >= returns_at:
        in_box, stashed, returns_at = stashed + in_box, "", None
        return True
RULE = "\u2500" * 40
FOLDED = 1000
drawn_said = ""
def said():
    try:
        return open(os.path.join(ctl, "said")).read()
    except FileNotFoundError:
        return ""
def draw(printed=""):
    """The whole screen, as Claude Code's looks at the bottom."""
    global drawn_said
    if not boxed or questions or os.path.exists(os.path.join(ctl, "undrawn")):
        return
    drawn_said = said()
    if dialogs:
        lines = [RULE] + dialog_lines(asks[dialogs[0]]["request"])
    elif menu:
        lines = ["    Verbose output                              off",
                 "    Theme                                       Dark mode \u203a",
                 "  \u2193 to navigate \u00b7 esc to go back"]
    else:
        waits = later_commands or any(q[2] == "behind" for q in queued)
        held = in_box or ("Press up to edit queued messages" if waits else "")
        sign, held = ("!", held[1:].lstrip(" ")) if held.startswith("!") else ("\u276f", held)
        held = "[Pasted text #1]" if len(held) > FOLDED else held.replace("\n", "\r\n  ")
        above = "%40s" % ("draft stashed" if stashed else "")
        if in_box.startswith("/") and stash_mode():
            above = "  \u276f /model             Switch model"
        under = "  ! for shell mode" if sign == "!" else "  ? for shortcuts"
        if shell:
            seconds = int(time.time() - shell["began"])
            printed = "! %s\r\n  \u23bf  Running\u2026 (%ds)" % (shell["command"], seconds)
        if shell or turns:
            under = "  \u23f5\u23f5 auto mode on (shift+tab to cycle) \u00b7 esc to interrupt"
        lines = [printed, above, RULE, sign + " " + held, RULE, under]
    os.write(1, ("\x1b[2J\x1b[H" + "\r\n".join(drawn_said.split("\n") + lines)).encode("utf-8"))
shell = None  # the "!" command that runs
def run_shell(text):
    """A "!" prompt, taken once no turn runs."""
    global shell, in_box, n_turns
    untaken = os.path.join(ctl, "untaken")
    if os.path.exists(untaken):
        in_box = text + ("\n" if open(untaken).read() == "row" else "")
        events.write("left %s\n" % text)
        draw()
        return
    n_turns += 1
    out, err = (open(os.path.join(ctl, "shell-" + name), "w+b") for name in ("out", "err"))
    proc = subprocess.Popen(["sh", "-c", text[1:]], stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                            start_new_session=True)
    shell = {"proc": proc, "out": out, "err": err, "text": text, "command": text[1:].strip(),
             "turn": "turn-%d" % n_turns, "stamp": stamp_now(), "began": time.time(), "second": 0}
    events.write("shell %s\n" % text)
    draw()
def follow_shell():
    """It is over, or another second went by."""
    global shell
    if shell["proc"].poll() is None:
        second = int(time.time() - shell["began"])
        if second != shell["second"]:
            shell["second"] = second
            draw()
        return
    ran, shell = shell, None
    texts = []
    for f in (ran["out"], ran["err"]):
        f.seek(0)
        text = f.read().decode("utf-8", "replace")
        texts.append(text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
        f.close()
    out, err = texts
    # One that failed has both in the second.
    out, err = ("", out + err) if ran["proc"].returncode else (out.rstrip("\n"), err)
    turn = ran["turn"]
    log({"type": "user", "uuid": "b-" + turn, "promptId": turn, "timestamp": ran["stamp"],
         "message": {"role": "user", "content": "<bash-input>%s</bash-input>" % ran["command"]}})
    log({"type": "user", "uuid": "o-" + turn, "promptId": turn, "message": {"role": "user", "content":
         "<bash-stdout>%s</bash-stdout><bash-stderr>%s</bash-stderr>" % (out, err)}})
    turns.append(turn)
    events.write("ran %s\n" % ran["text"])
    draw()
def stop_shell():
    global shell, in_box, queued
    os.killpg(shell["proc"].pid, signal.SIGKILL)
    shell["proc"].wait()
    in_box, shell, stopped = "\n".join([shell["text"]] + [q[0] for q in queued]), None, shell["text"]
    for _ in queued:
        log({"type": "queue-operation", "operation": "remove"})
    queued = []
    events.write("stopped %s\n" % stopped)
def record_command(text):
    name, _, given = text.partition(" ")
    tags = "<command-name>%s</command-name>\n<command-message>%s</command-message>\n<command-args>%s</command-args>"
    log({"type": "system", "subtype": "local_command", "uuid": os.urandom(8).hex(),
         "content": tags % (name, name[1:], given)})
def command(text):
    """One of the agent's own, typed with its Enter."""
    global menu, in_box, session, transcript
    name = text.split()[0]
    if name == "/config":
        menu = 2
        events.write("menu 2\n")
    elif name == "/exit":
        end_hooks()
        os._exit(0)
    elif name == "/stuck":
        in_box = text
        events.write("stuck %s\n" % text)
    elif turns:
        later_commands.append(text)
        log({"type": "queue-operation", "operation": "enqueue", "content": text})
        events.write("queued %s\n" % text)
    elif name == "/hello":
        begin_turn(text)
        return
    elif name == "/context":
        record_command(text)
        log({"type": "system", "subtype": "local_command", "uuid": os.urandom(8).hex(),
             "content": "<local-command-stdout>Context usage</local-command-stdout>"})
        events.write("printed %s\n" % text)
        draw("Context usage")
        return
    elif name == "/clear":
        session = "cleared-" + os.urandom(4).hex()
        transcript = os.path.join(os.path.dirname(transcript), session + ".jsonl")
        open(transcript, "a").close()
        fire("SessionStart", {"transcript_path": transcript, "source": "clear"})
        events.write("cleared\n")
    else:
        log({"type": "system", "subtype": "informational", "uuid": os.urandom(8).hex(),
             "content": "Unknown command: " + name})
        events.write("unknown %s\n" % text)
    draw()
def keys(data):
    """Keys on their own, to a box or a menu."""
    global menu, in_box
    if dialogs and data == b"\x1b":
        open(os.path.join(ctl, "terminal-esc-%d" % dialogs[0]), "w").close()
        return True
    if (questions or dialogs) and data and START not in data:
        events.write("into the question %s\n" % data.decode("utf-8", "replace"))
        return True
    if data == b"\x1b" and menu:
        if os.path.exists(os.path.join(ctl, "deaf")):
            events.write("deaf\n")
            return True
        menu -= 1
        events.write("menu %d\n" % menu)
    elif data == b"\x1b" and shell:
        while os.path.exists(os.path.join(ctl, "hold-stop")):
            time.sleep(0.02)
        stop_shell()
    elif data == b"!" and not (menu or in_box):
        sign = os.path.join(ctl, "hold-sign")
        while os.path.exists(sign):
            if open(sign).read():
                draw()
            time.sleep(0.02)
        in_box = "!"
    elif data == b"\x1b" and in_box == "!":
        in_box = ""
        events.write("emptied\n")
    elif in_box.startswith("!") and set(data) <= {0x05, 0x15, 0x7f}:
        for key in data:
            if key == 0x15:
                in_box = in_box[:max(in_box.rfind("\n") + 1, 1)]
            elif key == 0x7f and in_box:
                in_box = in_box[:-1]
                if not in_box:
                    events.write("emptied\n")
    elif in_box.startswith("!") and data.isalnum():
        in_box += data.decode()
    elif data == b"\x1b" and turns:
        open(os.path.join(ctl, "interrupt"), "w").close()
    elif data == b"\x1b":
        events.write("rewind\n")
    elif data == b"\x05\x15":
        in_box = ""
        events.write("emptied\n")
    elif menu and data and START not in data:
        events.write("into the menu %s\n" % data.decode("utf-8", "replace"))
    elif data == b"\x0f":
        menu = 1
        events.write("view\n")
    else:
        return False
    draw()
    return True

asked, questions = set(), set()
draw()
transcribed = 0
commands_run = set()

def begin_turn(text):
    global n_turns
    n_turns += 1
    turn = "turn-%d" % n_turns
    fire("UserPromptSubmit", {"prompt": tagged(text), "prompt_id": turn})
    content = tagged(text)
    if boxed and text.startswith("/"):
        # A command that starts a turn (Claude Code 2.1.357).
        name = text.split()[0]
        content = "<command-message>%s</command-message>\n<command-name>%s</command-name>" % (name[1:], name)
    log({"type": "user", "uuid": "u-%d" % n_turns, "promptId": turn,
         "message": {"role": "user", "content": content}})
    draw()
    if os.environ.get("FAKE_AUTH_STATUS") == "signed_out":
        signed_out(turn)
    else:
        turns.append(turn)

def stamp_now():
    now = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".%03dZ" % (int(now * 1000) % 1000)
def tagged(text):
    """A prompt as Claude Code 2.1.358 records it: a paste of several lines
    stands between tags of its own, and such a tag in it gets a backslash."""
    if "\n" not in text:
        return text
    text = text.replace("<pasted_content", "<\\pasted_content").replace("</pasted_content", "<\\/pasted_content")
    return '\n\n<pasted_content id="9957">\n%s\n</pasted_content id="9957">\n' % text
START, END = b"\x1b[200~", b"\x1b[201~\r"
buf = b""
while True:
    ready, _, _ = select.select([0], [], [], 0.02)
    if text_returns():
        draw()
    if ready:
        # Hooks that ended before this input arrived are logged first, so
        # the events show which came first.
        for n, ask in asks.items():
            answered(n, ask)
        data = os.read(0, 65536)
        if not data:
            break
        log_in.write(data)
        events.write("input %d\n" % len(data))
        buf += data
        while settings:
            s = buf.find(START)
            e = buf.find(END, s + 1) if s >= 0 else -1
            if e < 0:
                break
            if boxed and s:
                keys(buf[:s])  # pressed right before it
            text = buf[s + len(START):e].decode("utf-8", "replace")
            buf = buf[e + len(END):]
            while os.path.exists(os.path.join(ctl, "hold-prompt")):
                time.sleep(0.02)
            if menu:
                events.write("into the menu %s\n" % text)
                continue
            if dialogs:
                events.write("into the question %s\n" % text)
                continue
            if in_box == "!" and text.startswith("!"):
                text = text[1:]  # for the sign that is there, as older versions did
            bang = boxed and (in_box.startswith("!") or text.startswith("!") and len(text) <= FOLDED)
            text, in_box = in_box + text, ""
            if boxed and text.endswith("\\"):
                in_box = text[:-1] + "\n"
                events.write("another line %s\n" % text)
                draw()
                continue
            text_taken()
            if boxed and text.startswith("/"):
                command(text)
                continue
            if bang and not (turns or shell):
                run_shell(text)
                continue
            # Like a real agent's interface, show the prompt on the screen
            # (only when the test asks: `echo` in the control directory).
            if os.path.exists(os.path.join(ctl, "echo")):
                os.write(1, text.replace("\n", "\r\n").encode("utf-8") + b"\r\n")
            queue = os.path.join(ctl, "queue")
            if shell or bang:
                # 2.1.358: no hook before it is taken out again.
                log({"type": "queue-operation", "operation": "enqueue"})
                queued.append((text, stamp_now(), "behind"))
                events.write("queued %s\n" % text)
                draw()
                continue
            if settings and turns and os.path.exists(queue):
                # Claude Code 2.1.302 queues input written during a turn.
                mode = open(queue).read().strip() or "tool"
                stamp = stamp_now()
                fire("UserPromptSubmit", {"prompt": tagged(text), "prompt_id": turns[0]})
                log({"type": "queue-operation", "operation": "enqueue", "timestamp": stamp,
                     "content": tagged(text).strip()})
                queued.append((text, stamp, mode))
                events.write("queued %s\n" % text)
                draw()
                continue
            begin_turn(text)
        if boxed and buf and START not in buf and (keys(buf) or stash_mode() and box_keys(buf)):
            buf = b""
        typed = os.path.join(ctl, "typed")
        if buf.endswith(b"\r") and os.path.exists(typed):
            line, buf = buf[:-1].rpartition(b"\r")[2], b""
            os.remove(typed)
            begin_turn(line.decode("utf-8", "replace"))
        while True:
            m = buf.find(b"/model ")
            r = buf.find(b"\r", m) if m >= 0 else -1
            if r < 0 or START in buf[m:r]:
                break
            name = buf[m + len(b"/model "):r].decode("utf-8", "replace")
            buf = buf[:m] + buf[r + 1:]
            with open(os.path.join(ctl, "model"), "w") as f:
                f.write(name + "\n")
            os.write(1, ("Set model to %s\r\n" % name).encode("utf-8"))
            draw("Set model to " + name)
            events.write("model %s\n" % name)
    elif boxed and stash_mode() and START in buf and buf.endswith(END[:-1]):
        # A paste of the person's, without an Enter.
        in_box += buf.replace(START, b"").replace(END[:-1], b"").decode("utf-8", "replace")
        buf = b""
        draw()
    if os.path.exists(os.path.join(ctl, "exit")):
        break
    if boxed and said() != drawn_said:
        draw()
    # A real child of the agent exercises the runtime's peer-pid ancestry.
    for name in sorted(os.listdir(ctl)):
        if name.startswith("run-") and name.endswith(".json") and name not in commands_run:
            commands_run.add(name)
            request = json.load(open(os.path.join(ctl, name)))
            try:
                result = subprocess.run(request["argv"], capture_output=True, text=True, timeout=15)
                output = {"code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
            except Exception as error:
                output = {"code": -1, "stdout": "", "stderr": str(error)}
            path = os.path.join(ctl, name[:-5] + ".out")
            with open(path + ".tmp", "w") as f:
                json.dump(output, f)
            os.replace(path + ".tmp", path)
    scripted = os.path.join(ctl, "transcript-%d.jsonl" % (transcribed + 1))
    if transcript and os.path.exists(scripted):
        transcribed += 1
        for line in open(scripted):
            if line.strip():
                log(json.loads(line))
        events.write("transcribed %d\n" % transcribed)
    if shell:
        follow_shell()
    interrupt = os.path.join(ctl, "interrupt")
    if turns and os.path.exists(interrupt):
        os.remove(interrupt)
        turn = turns.pop(0)
        log({"type": "user", "uuid": "i-" + turn, "promptId": turn, "message": {
            "role": "user", "content": [{"type": "text", "text": "[Request interrupted by user]"}]}})
        events.write("interrupted %s\n" % turn)
    complete = os.path.join(ctl, "complete")
    if turns and os.path.exists(complete):
        content = [{"type": "text", "text": "done"}]
        error = None
        try:
            given = json.load(open(complete))
            if isinstance(given, list):
                content = given
            if isinstance(given, str):
                error = given
        except ValueError:
            pass
        os.remove(complete)
        turn = turns.pop(0)
        later = [q for q in queued if q[2] in ("text", "behind")]
        for k, (text, stamp, _) in enumerate([q for q in queued if q[2] not in ("text", "behind")]):
            # Taken at a tool boundary, inside the turn: no user entry.
            log({"type": "queue-operation", "operation": "remove", "content": tagged(text).strip(),
                 "reason": "absorbed_mid_turn"})
            log({"type": "attachment", "uuid": "q-%s-%d" % (turn, k), "timestamp": stamp,
                 "attachment": {"type": "queued_command", "prompt": tagged(text).strip(), "commandMode": "prompt",
                                "timestamp": stamp, "humanTurn": True}})
        queued = []
        if error is None:
            log({"type": "assistant", "uuid": "a-" + turn, "promptId": turn,
                 "message": {"id": "msg-" + turn, "role": "assistant",
                             "content": content, "stop_reason": "end_turn"}})
            fire("Stop", {})
        else:
            api_error(turn, error)
        events.write("completed %s\n" % turn)
        for text, _, mode in later:
            # Queued during the text: the next turn's prompt, no hook.
            log({"type": "queue-operation", "operation": "dequeue"})
            if mode == "behind" and text.startswith("!"):
                run_shell(text)
                continue
            if mode == "behind":
                fire("UserPromptSubmit", {"prompt": tagged(text), "prompt_id": "turn-%d" % (n_turns + 1)})
            n_turns += 1
            turn = "turn-%d" % n_turns
            log({"type": "user", "uuid": "u-%d" % n_turns, "promptId": turn, "promptSource": "queued",
                 "message": {"role": "user", "content": tagged(text)}})
            turns.append(turn)
            events.write("dequeued %s %s\n" % (turn, text))
        if not turns:
            waited, later_commands[:] = later_commands[:], []
            for text in waited:
                log({"type": "queue-operation", "operation": "dequeue"})
                command(text)
    for name in sorted(os.listdir(ctl)):
        if name.startswith("question-") and name[9:] not in asked:
            n = name[9:]
            asked.add(n)
            questions.add(n)
            fire("PreToolUse", {"tool_name": "AskUserQuestion", "tool_use_id": "toolu-q" + n,
                                "tool_input": {"questions": [{"question": "Which one?"}]}})
            os.write(1, "Which one?\r\n\u276f 1. Red\r\n  2. Blue\r\n  3. Chat about this\r\n\r\n"
                        "Enter to select \u00b7 \u2191/\u2193 to navigate \u00b7 Esc to cancel\r\n".encode("utf-8"))
            events.write("question %s\n" % n)
        if name.startswith("answer-") and name[7:] in questions:
            n = name[7:]
            questions.discard(n)
            os.remove(os.path.join(ctl, name))
            fire("PostToolUse", {"tool_name": "AskUserQuestion", "tool_use_id": "toolu-q" + n,
                                 "tool_response": {"answers": {"Which one?": "Red"}}})
            os.write(1, b"\x1b[2J\x1b[H")
            draw()
            events.write("answered %s\n" % n)
    for name in sorted(os.listdir(ctl)):
        if name.startswith("ask-") and name.endswith(".json"):
            n = int(name[4:-5])
            if n in asks:
                continue
            request = json.load(open(os.path.join(ctl, name)))
            if not request.pop("quiet", False):
                log({"type": "assistant", "uuid": "t-%d" % n, "promptId": turn_id(),
                     "message": {"id": "msg-t-%d" % n, "role": "assistant", "content": [
                         {"type": "tool_use", "id": "toolu-%d" % n, "name": request["tool_name"],
                          "input": request["tool_input"]}], "stop_reason": "tool_use"}})
            # As Claude Code does (with FAKE_PRETOOLUSE=1; the shared
            # fixtures model an agent that sends none): the call's
            # PreToolUse (synchronous, with its tool_use_id) runs to its end
            # before PermissionRequest.
            if settings and (os.environ.get("FAKE_PRETOOLUSE") == "1" or request["tool_name"] in ASKING):
                fire("PreToolUse", dict(tool_name=request["tool_name"], tool_input=request["tool_input"],
                                        tool_use_id="toolu-%d" % n))
            payload = dict(request, hook_event_name="PermissionRequest", session_id=session)
            proc = subprocess.Popen(["sh", "-c", permission], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            proc.stdin.write(json.dumps(payload).encode())
            proc.stdin.close()
            asks[n] = {"proc": proc, "request": request, "done": False}
            if boxed and "agent_id" not in request:
                dialogs.append(n)
                draw()
            events.write("asked %d\n" % n)
    for n, ask in asks.items():
        request = ask["request"]
        tool = {"tool_name": request["tool_name"], "tool_input": request["tool_input"]}
        for what in ("terminal-yes", "terminal-no", "terminal-esc", "kill", "stop"):
            path = os.path.join(ctl, "%s-%d" % (what, n))
            if not os.path.exists(path):
                continue
            os.remove(path)
            if what == "terminal-yes":
                if request["tool_name"] in ASKING:
                    chosen = {q["question"]: q["options"][0]["label"] for q in tool["tool_input"].get("questions", [])}
                    asked_and_answered(n, request, dict(tool["tool_input"], answers=chosen, annotations={}))
                else:
                    fire("PostToolUse", dict(tool, tool_response={"stdout": "ok"}, tool_use_id="toolu-%d" % n))
                    tool_result(n, "ok", False)
                dialog_gone(n)
                events.write("ran %d\n" % n)
            elif what in ("terminal-no", "terminal-esc"):
                if what == "terminal-esc":
                    ask["proc"].terminate()
                    events.write("escaped %d\n" % n)
                dialog_gone(n)
                tool_result(n, REJECTED, True)
                if what == "terminal-esc":
                    log({"type": "user", "uuid": "i-%d" % n, "promptId": turn_id(), "message": {
                        "role": "user", "content": [
                            {"type": "text", "text": "[Request interrupted by user for tool use]"}]}})
                events.write("refused %d\n" % n)
            elif what == "kill":
                ask["proc"].kill()
            else:
                ask["proc"].send_signal(signal.SIGSTOP)
                events.write("stopped %d\n" % n)
        answered(n, ask)
end_hooks()
