#!/bin/sh
# Stand-in for the interactive Claude CLI, used by Atem's chat tests.
# Runs the hook command Atem put in --settings for each lifecycle event and
# writes a transcript the way Claude Code 2.1.x does (see claude/README.md).
# Each bracketed-paste line read from the terminal is one prompt; "exit" quits.
# It prints nothing, so Atem saves no session log for it, except for:
# - a typed "/model <name>" line: "Set model to <name>", the name written to
#   $FAKE_MODEL_FILE when set;
# - a prompt while signed out ($FAKE_AUTH_STATUS=signed_out, or the contents of
#   $FAKE_PROMPT_AUTH_FILE when that file exists): Claude Code's
#   "Not logged in · Please run /login", on the screen and in the transcript;
# - after a turn, while $FAKE_DIALOG_FILE exists: a permission dialog as
#   Claude Code draws it ("Do you want to …", "Esc to cancel"), left open.
# `auth status --json` is answered first, as Claude Code 2.1.346 answers it,
# by $FAKE_AUTH_STATUS: signed_in (default), signed_out, key, third_party, or
# hang (sleeps past Atem's 15 s timeout); the content of $FAKE_AUTH_FILE
# instead, when that file exists.
# `auth login --claudeai|--console|--sso` prints its link as Claude Code does
# (an OSC 8 hyperlink, its text shortened; on $FAKE_LOGIN_DOMAIN, default
# claude.ai) and reads the page's code: $FAKE_LOGIN_CODE (default fake-code)
# writes signed_in to $FAKE_AUTH_FILE and exits 0, any other exits 1.
fake_auth() {
    if [ -n "$FAKE_AUTH_FILE" ] && [ -f "$FAKE_AUTH_FILE" ]; then
        cat "$FAKE_AUTH_FILE"
    else
        printf '%s\n' "${FAKE_AUTH_STATUS:-signed_in}"
    fi
}
if [ "$1" = auth ] && [ "$2" = login ]; then
    case "$3" in
        --claudeai|--console|--sso) ;;
        *) printf "error: unknown option '%s'\n" "$3" >&2; exit 1 ;;
    esac
    domain=${FAKE_LOGIN_DOMAIN:-claude.ai}
    printf 'Opening browser to sign in\342\200\246\n'
    printf '\033[2mBrowser did not open? Use the url below to sign in:\033[22m\n\n'
    printf '\033]8;;https://%s/oauth/authorize?code=true&client_id=fake&state=fake-state\033\\\033[36mhttps://%s/oauth/authorize?code=true\342\200\246\033[39m\033]8;;\033\\\n\n' "$domain" "$domain"
    printf 'Paste code here if prompted > '
    IFS= read -r code
    if [ "$code" = "${FAKE_LOGIN_CODE:-fake-code}" ]; then
        [ -z "$FAKE_AUTH_FILE" ] || printf 'signed_in\n' > "$FAKE_AUTH_FILE"
        printf '\nLogin successful.\n'
        exit 0
    fi
    printf '\nOAuth error: Invalid code\n'
    exit 1
fi
if [ "$1" = auth ] && [ "$2" = status ]; then
    case "$(fake_auth)" in
        signed_out)
            printf '%s\n' '{' '  "loggedIn": false,' '  "authMethod": "none",' '  "apiProvider": "firstParty"' '}'
            exit 1 ;;
        key)
            printf '%s\n' '{' '  "loggedIn": true,' '  "authMethod": "api_key",' '  "apiProvider": "firstParty",' '  "apiKeySource": "ANTHROPIC_API_KEY"' '}'
            exit 0 ;;
        third_party)
            printf '%s\n' '{' '  "loggedIn": true,' '  "authMethod": "third_party",' '  "apiProvider": "bedrock"' '}'
            exit 0 ;;
        hang) exec sleep 60 ;;
        *)
            printf '%s\n' '{' '  "loggedIn": true,' '  "authMethod": "claude.ai",' '  "apiProvider": "firstParty",' '  "email": "dev@example.com",' '  "orgId": "00000000-0000-0000-0000-000000000000",' '  "orgName": "Example",' '  "subscriptionType": "max"' '}'
            exit 0 ;;
    esac
fi
settings=
session=
while [ $# -gt 0 ]; do
    case "$1" in
        --settings) settings=$2; shift ;;
        --session-id) session=$2; shift ;;
    esac
    shift
done
[ -n "$settings" ] || exec cat >/dev/null
[ -n "$session" ] || session=fake-session
hook=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["hooks"]["Stop"][0]["hooks"][0]["command"])' "$settings")
chat_dir=$(dirname "$settings")
transcript="$(dirname "$chat_dir")/transcripts/$session.jsonl"
mkdir -p "$(dirname "$transcript")"
: >> "$transcript"

fire() { printf '%s' "$1" | sh -c "$hook"; }
log() { printf '%s\n' "$1" >> "$transcript"; }
json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
signed_out() {
    state=${FAKE_AUTH_STATUS:-signed_in}
    if [ -n "$FAKE_PROMPT_AUTH_FILE" ] && [ -f "$FAKE_PROMPT_AUTH_FILE" ]; then
        state=$(cat "$FAKE_PROMPT_AUTH_FILE")
    fi
    [ "$state" = signed_out ]
}

# Cooked mode: the paste's final \r arrives as a newline.
stty -echo icrnl 2>/dev/null || true
fire "{\"hook_event_name\":\"SessionStart\",\"session_id\":\"$session\",\"transcript_path\":\"$transcript\",\"source\":\"startup\"}"

esc=$(printf '\033')
n=0
while IFS= read -r line; do
    case "$line" in
        *"$esc[200~"*)
            n=$((n + 1))
            text=${line#*"$esc[200~"}
            text=${text%"$esc[201~"*}
            t=$(json_escape "$text")
            # Now, in ms (as Claude Code writes it): a remote prompt pairs
            # only with a transcript entry from after its paste. Taken when
            # the prompt is submitted, before its UserPromptSubmit hook runs,
            # and used for the whole turn: the worst case an agent may stamp
            # (Atem never pairs an entry with its hook by their times).
            ts=$(python3 -I -c 'import time; t = time.time(); print(time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % (int(t * 1000) % 1000))')
            fire "{\"hook_event_name\":\"UserPromptSubmit\",\"session_id\":\"$session\",\"prompt\":\"$t\",\"prompt_id\":\"p-$n\"}"
            log "{\"type\":\"user\",\"uuid\":\"u-$n\",\"promptId\":\"p-$n\",\"timestamp\":\"$ts\",\"message\":{\"role\":\"user\",\"content\":\"$t\"}}"
            if signed_out; then
                # As Claude Code 2.1.x answers without a login: a synthetic
                # API error message, no model call.
                printf 'Not logged in · Please run /login\r\n'
                log "{\"type\":\"assistant\",\"uuid\":\"a-$n-1\",\"promptId\":\"p-$n\",\"timestamp\":\"$ts\",\"isApiErrorMessage\":true,\"message\":{\"id\":\"msg-$n\",\"model\":\"<synthetic>\",\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"Not logged in · Please run /login\"}],\"stop_reason\":\"stop_sequence\"}}"
                fire "{\"hook_event_name\":\"StopFailure\",\"session_id\":\"$session\"}"
                continue
            fi
            fire "{\"hook_event_name\":\"PreToolUse\",\"session_id\":\"$session\",\"tool_name\":\"Bash\"}"
            log "{\"type\":\"assistant\",\"uuid\":\"a-$n-1\",\"promptId\":\"p-$n\",\"timestamp\":\"$ts\",\"message\":{\"id\":\"msg-$n\",\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"tool-$n\",\"name\":\"Bash\",\"input\":{\"command\":\"echo hi\"}}],\"stop_reason\":\"tool_use\"}}"
            fire "{\"hook_event_name\":\"PostToolUse\",\"session_id\":\"$session\",\"tool_name\":\"Bash\"}"
            log "{\"type\":\"user\",\"uuid\":\"r-$n\",\"promptId\":\"p-$n\",\"timestamp\":\"$ts\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"tool-$n\",\"content\":\"hi\"}]}}"
            log "{\"type\":\"assistant\",\"uuid\":\"a-$n-2\",\"promptId\":\"p-$n\",\"timestamp\":\"$ts\",\"message\":{\"id\":\"msg-$n\",\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"reply $n\"}],\"stop_reason\":\"end_turn\"}}"
            # The Stop hook runs after the transcript's end_turn, and Atem's
            # 200 ms poll may read it a pass later (as on slower hosts):
            # the transcript end alone must make the session ready.
            sleep 0.3
            fire "{\"hook_event_name\":\"Stop\",\"session_id\":\"$session\"}"
            if [ -n "$FAKE_DIALOG_FILE" ] && [ -f "$FAKE_DIALOG_FILE" ]; then
                printf 'Do you want to make this edit to notes.md?\r\n> 1. Yes\r\n  2. No\r\n\r\nEsc to cancel\r\n'
            fi
            ;;
        "/model "*)
            model=${line#/model }
            [ -z "$FAKE_MODEL_FILE" ] || printf '%s\n' "$model" > "$FAKE_MODEL_FILE"
            printf 'Set model to %s\r\n' "$model"
            ;;
        exit) exit 0 ;;
    esac
done
