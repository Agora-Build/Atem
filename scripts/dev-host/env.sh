#!/usr/bin/env bash
# Atem dev host (NON-PRODUCTION): one isolated Atem host for the joint Part II run of host
# senders, on a debug build with the delegated host-work test hook. README.md says how to use
# it. Never use this build, this file or its profiles for real work.
#
# This file is $ROOT/env.sh: ROOT is the directory the artifact was unpacked into, and
# everything of this host lives under it (HOME=$ROOT/home, XDG_RUNTIME_DIR=$ROOT/run, the
# binary and the fake agent in $ROOT/bin, the agent's directory in $ROOT/work). One ROOT is
# one host: two hosts never share a ROOT. It runs with bash 3.2 (macOS) and newer.
#
#   env.sh setup p2-genie|p2-truck   once: makes ROOT's directories and installs the
#                                    profile's config.toml, runtime.toml and env file (never
#                                    replaces config.toml, or a runtime.toml that differs)
#   env.sh                           `atem runtime` in the foreground: run it in tmux. Its
#                                    output is appended to $ROOT/home/.config/atem/runtime.log.
#   env.sh stop                      SIGTERM to the runtime (the pid in runtime.lock), then
#                                    waits for it to exit. Its workers keep running; the next
#                                    start adopts them.
#   env.sh fake run <command...>     the fake agent runs <command> as its own child (so
#                                    `atem message send|reply` run inside its session);
#                                    env.sh prints what it printed and exits with its status
#   env.sh fake complete             ends the fake agent's oldest open turn
#   env.sh <atem args>               any other atem command in this host's environment, e.g.
#                                    `env.sh status`, `env.sh pair`, `env.sh runtime check`,
#                                    `env.sh agent launch claude` (run in $ROOT/work/<profile>)
#
# NEVER use `atem runtime restart` (or `atem runtime start`), even where `atem status`
# suggests it: no atem client passes ATEM_TEST_* on, so the runtime it starts has no hook
# (designs/agent-hosting.md §14, step 2). To restart: `env.sh stop`, then `env.sh`. env.sh
# refuses both, and any command that could start a runtime itself (`pair`, `agent …`,
# `cred …`, …) unless this host's runtime runs, started by env.sh with the hook it sets.
# Only `status`, `--version`, `runtime check`, `task`, `message`, `config`, `unpair` and
# `logout` go through without one: none of them starts a runtime.
# Never replace $ROOT/bin/atem while the runtime runs: atem tells builds apart by the
# executable's size and mtime, and a client of "another build" replaces the running runtime
# with one that has no hook. Stop first, then unpack a new build over ROOT.
#
# To turn host.senders (or the whole hook) off: edit the ATEM_TEST_HOST_FEATURES line below,
# then `env.sh stop` and `env.sh` (§14, "Host senders on a dev host", step 6).

set -euo pipefail
umask 077
die() { echo "env.sh: $*" >&2; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root_chars='^/[A-Za-z0-9._/-]+$'
[[ $ROOT =~ $root_chars ]] ||
  die "$ROOT: ROOT may hold only letters, digits and . _ / -: unpack the artifact into another directory"
# The runtime's and workers' Unix sockets live under $ROOT/run (at most 104 bytes a path).
[ "${#ROOT}" -le 60 ] || die "ROOT ($ROOT) is longer than 60 bytes: unpack the artifact into a shorter path"

ATEM="$ROOT/bin/atem"
PROFILE_FILE="$ROOT/profile"

# The profile this ROOT is (written by `setup`), or the one `setup` is given.
PROFILE=""
if [ -f "$PROFILE_FILE" ]; then
  PROFILE="$(cat "$PROFILE_FILE")"
  case "$PROFILE" in p2-genie | p2-truck) ;; *) die "$PROFILE_FILE names no profile (p2-genie, p2-truck)" ;; esac
fi
if [ "${1-}" = setup ]; then
  [ $# -le 2 ] || die "usage: env.sh setup p2-genie|p2-truck"
  want="${2:-$PROFILE}"
  case "$want" in
    p2-genie | p2-truck) ;;
    *) die "usage: env.sh setup p2-genie|p2-truck (p2-genie: the receiving host, Genie; p2-truck: the sending host, Truck)" ;;
  esac
  [ -z "$PROFILE" ] || [ "$PROFILE" = "$want" ] ||
    die "this ROOT is already the $PROFILE host: one ROOT is one host; unpack the artifact into another ROOT for $want"
  PROFILE="$want"
fi

# This host only: nothing of the calling shell's Atem, Astation or agent settings.
for name in $(compgen -e); do
  case "$name" in
    ATEM_* | ASTATION_* | CLAUDE_CLI_* | CODEX_CLI_* | CODEX_HOME | XDG_CONFIG_HOME | FAKE_*) unset "$name" ;;
  esac
done
export HOME="$ROOT/home"
export XDG_RUNTIME_DIR="$ROOT/run"
export XDG_CONFIG_HOME="$HOME/.config"
export PATH="$ROOT/bin:$PATH"
export ATEM_RUNTIME_IDLE_SECS=86400
# The hook (debug builds only): delegated host work, its owner alerts, and host senders.
export ATEM_TEST_HOST_FEATURES=host.delegated,host.alerts,host.senders
# The agent: the scripted fake one (the profile's env_file gives the session the same values).
export CLAUDE_CLI_BIN="$ROOT/bin/fake-agent.py"
FAKE_DIR=""
if [ -n "$PROFILE" ]; then
  export FAKE_DIR="$ROOT/fake/$PROFILE"
fi

CONFIG="$HOME/.config/atem"
LOG="$CONFIG/runtime.log"
# The pid env.sh started the runtime as, and the hook it gave it.
STARTED="$XDG_RUNTIME_DIR/env.sh-runtime"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# A string field of SOURCE.json (written by scripts/package-dev-host.sh, one key a line);
# nothing without the file.
source_field() {
  [ -f "$ROOT/SOURCE.json" ] || return 0
  sed -n "s/^ *\"$1\": \"\\([^\"]*\\)\",\{0,1\}\$/\\1/p" "$ROOT/SOURCE.json" | head -n 1 || true
}

# What SOURCE.json says this build is.
source_note() {
  local commit
  commit="$(source_field commit)"
  if [ -n "$commit" ]; then
    echo "SOURCE.json: commit $commit, $(source_field target)"
  else
    echo "no SOURCE.json in $ROOT"
  fi
}

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  printf '%s' "${s%"${s##*[![:space:]]}"}"
}

# The pid of this host's running `atem runtime`, if one runs: the pid in runtime.lock, whose
# process is $ATEM with the single argument `runtime`.
runtime_pid() {
  local pid args comm digits='^[0-9]+$'
  pid="$(trim "$(cat "$CONFIG/runtime.lock" 2>/dev/null || true)")"
  [[ $pid =~ $digits ]] || return 1
  args="$(trim "$(ps -ww -o args= -p "$pid" 2>/dev/null || true)")"
  [ "$args" = "$ATEM runtime" ] || return 1
  comm="$(trim "$(ps -o comm= -p "$pid" 2>/dev/null || true)")"
  [ "${comm##*/}" = atem ] || return 1
  echo "$pid"
}

# Refuses unless this host's runtime runs, started by env.sh with the hook this file sets.
need_runtime() {
  local pid exe
  pid="$(runtime_pid)" ||
    die "no runtime of this host runs. Start it first (\`$ROOT/env.sh\` in tmux): \`atem $1\` would start one without the hook."
  [ "$(cat "$STARTED" 2>/dev/null || true)" = "$pid ${ATEM_TEST_HOST_FEATURES-}" ] ||
    die "the runtime (pid $pid) wasn't started by env.sh with ATEM_TEST_HOST_FEATURES=${ATEM_TEST_HOST_FEATURES-}: \`$ROOT/env.sh stop\`, then \`$ROOT/env.sh\`"
  # Linux only, an extra check: the executable it runs is still $ATEM.
  if [ -e "/proc/$pid/exe" ]; then
    exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
    [ "$exe" = "$ATEM" ] ||
      die "the runtime (pid $pid) runs $exe, not $ATEM (replaced while it ran?): \`$ROOT/env.sh stop\`, then \`$ROOT/env.sh\`"
  fi
}

stop_runtime() {
  local pid i
  pid="$(runtime_pid)" || die "no runtime of this host runs"
  kill -TERM "$pid"
  for i in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || { echo "env.sh ($PROFILE): stopped the runtime (pid $pid)"; return 0; }
    sleep 0.1
  done
  die "the runtime (pid $pid) still runs 10 s after SIGTERM"
}

# install_file <template> <dest> <mode> <if-different: replace|keep>
install_file() {
  local tmp
  tmp="$(mktemp "$2.XXXXXX")"
  sed -e "s|@ROOT@|$ROOT|g" "$1" >"$tmp"
  chmod "$3" "$tmp"
  if [ -e "$2" ]; then
    if cmp -s "$tmp" "$2"; then
      rm -f "$tmp"; echo "  unchanged  $2"; return 0
    fi
    if [ "$4" = keep ]; then
      rm -f "$tmp"; echo "  KEPT       $2 (it differs from $1: compare them by hand)"; return 0
    fi
  fi
  mv -f "$tmp" "$2"
  echo "  wrote      $2"
}

setup() {
  local here="$ROOT/profiles/$PROFILE" work="$ROOT/work/$PROFILE" want got
  [ -d "$here" ] || die "no $here: run the env.sh of an unpacked dev-host artifact"
  [ -x "$ATEM" ] || die "no $ATEM: unpack the whole artifact into $ROOT (README.md, \"Install\")"
  [ -x "$ROOT/bin/fake-agent.py" ] || die "no $ROOT/bin/fake-agent.py: unpack the whole artifact into $ROOT"
  got="$(sha256_of "$ATEM")"
  want="$(source_field atem_sha256)"
  [ -z "$want" ] || [ "$got" = "$want" ] ||
    die "$ATEM has sha256 $got, not SOURCE.json's $want: unpack the artifact again"
  mkdir -p "$CONFIG" "$XDG_RUNTIME_DIR" "$work" "$FAKE_DIR"
  chmod 0700 "$HOME" "$HOME/.config" "$CONFIG" "$XDG_RUNTIME_DIR"
  # $ROOT/work is runtime.toml's workspace root: no other user may write it, or its
  # profile's directory under it (designs/agent-workspaces.md section 2).
  chmod go-w "$ROOT/work" "$work"
  # A session's project is its workspace directory's project key: `local:<folder>` only outside
  # a Git checkout (designs/agent-workspaces.md section 3).
  if command -v git >/dev/null 2>&1 && git -C "$work" rev-parse --show-toplevel >/dev/null 2>&1; then
    die "$work is inside a Git checkout, so its project isn't local:$PROFILE: unpack the artifact outside any checkout"
  fi
  echo "env.sh: setting up $ROOT as the $PROFILE host"
  [ -f "$PROFILE_FILE" ] || echo "$PROFILE" >"$PROFILE_FILE"
  # Never replaced: atem adds this install's identity (instance_id, atem_id) to it.
  install_file "$here/config.toml" "$CONFIG/config.toml" 0600 keep
  install_file "$here/runtime.toml" "$CONFIG/runtime.toml" 0600 keep
  install_file "$here/$PROFILE.env" "$ROOT/$PROFILE.env" 0600 replace
  # The fake agent shows each prompt on its screen while `echo` exists (README.md).
  [ -e "$FAKE_DIR/echo" ] || : >"$FAKE_DIR/echo"
  [ -x /usr/bin/python3 ] || echo "  WARNING    fake-agent.py runs as /usr/bin/python3 -I, which this host lacks"
  [ -n "$want" ] || echo "  WARNING    no atem_sha256 in $ROOT/SOURCE.json to check $ATEM against"
  echo "  binary     $ATEM: sha256 $got ($(source_note))"
  echo "  NEXT       start the runtime (\`$ROOT/env.sh\` in tmux), then pair (README.md)"
}

# The fake agent's control files (tests/fixtures/approvals/fake-agent.py's header).
fake() {
  local name out i py status
  [ -n "$FAKE_DIR" ] && [ -d "$FAKE_DIR" ] || die "run \`$ROOT/env.sh setup p2-genie|p2-truck\` first"
  case "${1-}" in
    run)
      shift
      [ $# -ge 1 ] || die "usage: env.sh fake run <command> [args...]"
      if [ "$1" = atem ]; then shift; set -- "$ATEM" ${1+"$@"}; fi
      # A name no agent process saw (it runs each run-*.json name once), written whole.
      name="run-$(date +%s)-$$"
      out="$FAKE_DIR/$name.out"
      py='import json, sys; print(json.dumps({"argv": sys.argv[1:]}))'
      /usr/bin/python3 -I -c "$py" "$@" >"$FAKE_DIR/$name.json.tmp"
      mv "$FAKE_DIR/$name.json.tmp" "$FAKE_DIR/$name.json"
      for i in $(seq 1 300); do
        [ -e "$out" ] && break
        sleep 0.1
      done
      if [ ! -e "$out" ]; then
        rm -f "$FAKE_DIR/$name.json"
        die "the fake agent didn't run it within 30 s: is an agent session of this host running (README.md, \"Launch the agent\")?"
      fi
      rm -f "$FAKE_DIR/$name.json"
      # What it printed, then env.sh exits with its status (1 for one that isn't 0 to 255:
      # killed by a signal, or never run); its run-*.out is removed once read.
      py='import json, sys
r = json.load(open(sys.argv[1]))
sys.stdout.write(r["stdout"]); sys.stderr.write(r["stderr"])
code = r["code"]
sys.exit(code if isinstance(code, int) and 0 <= code <= 255 else 1)'
      status=0
      /usr/bin/python3 -I -c "$py" "$out" || status=$?
      rm -f "$out"
      exit "$status"
      ;;
    complete | interrupt)
      [ $# -eq 1 ] || die "usage: env.sh fake $1"
      : >"$FAKE_DIR/$1"
      echo "env.sh ($PROFILE): wrote $FAKE_DIR/$1: the fake agent's oldest open turn ends ($1)"
      ;;
    *) die "usage: env.sh fake run <command> [args...] | fake complete | fake interrupt" ;;
  esac
}

case "${1-}" in
  setup) setup; exit 0 ;;
  stop) stop_runtime; exit 0 ;;
  --version | -V)
    [ -x "$ATEM" ] || die "no $ATEM: unpack the whole artifact into $ROOT"
    "$ATEM" --version
    echo "env.sh: NON-PRODUCTION debug build, the test hook compiled in ($(source_note))"
    exit 0 ;;
esac
[ -n "$PROFILE" ] || die "run \`$ROOT/env.sh setup p2-genie\` (Genie) or \`$ROOT/env.sh setup p2-truck\` (Truck) first"
# Never another atem found on PATH.
[ -x "$ATEM" ] || die "no $ATEM: unpack the whole artifact into $ROOT (README.md, \"Install\")"
[ -f "$CONFIG/config.toml" ] || die "run \`$ROOT/env.sh setup $PROFILE\` first"
case "${1-}" in
  "") ;;  # the runtime, below
  fake) shift; fake ${1+"$@"}; exit 0 ;;
  runtime)
    [ "${2-}" = check ] && [ $# -eq 2 ] ||
      die "only \`runtime check\` here: start with \`env.sh\`, restart with \`env.sh stop\` then \`env.sh\` (\`atem runtime restart\` drops the hook)"
    exec "$ATEM" runtime check ;;
  status | task | message | config | unpair | logout | help | --help | -h)
    exec "$ATEM" "$@" ;;
  agent)
    need_runtime "$1"
    # A session matches the profile's route only in its directory.
    [ "${2-}" != launch ] || cd "$ROOT/work/$PROFILE"
    exec "$ATEM" "$@" ;;
  *) need_runtime "$1"; exec "$ATEM" "$@" ;;
esac

if pid="$(runtime_pid)"; then
  die "a runtime of this host already runs (pid $pid): \`$ROOT/env.sh stop\` first"
fi
mkdir -p "$XDG_RUNTIME_DIR" && chmod 0700 "$XDG_RUNTIME_DIR"
# exec keeps this pid: it becomes the runtime's.
printf '%s %s\n' "$$" "${ATEM_TEST_HOST_FEATURES-}" >"$STARTED"
printf '%s env.sh (%s): atem runtime, pid %s, ATEM_TEST_HOST_FEATURES=%s\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PROFILE" "$$" "${ATEM_TEST_HOST_FEATURES-(unset: hook off)}" >>"$LOG"
echo "env.sh ($PROFILE): atem runtime (pid $$) in the foreground; its output goes to $LOG"
exec "$ATEM" runtime >>"$LOG" 2>&1
