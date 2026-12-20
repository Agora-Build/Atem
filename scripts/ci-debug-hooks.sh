#!/usr/bin/env bash
# Usage: scripts/ci-debug-hooks.sh <shard> [--dry-run]
#
# CI's debug-hook tests (.github/workflows/test.yml, job `debug-hooks`), in two shards that
# run in parallel on Linux x86_64. Every test binary with debug-only `#[ignore]` tests (they
# need the test hooks in src/runtime/test_hooks.rs and the r9 host clock, which release
# builds leave out, so the Test workflow's release run ignores them) runs in a debug build,
# each test named in the log, and the shard fails if any of them is still ignored, except the
# tests ignored as `local link follow-up:` (a paired host connects only through the relay
# since the owner's decision of 2026-12-20; the local route proof's tests wait for its
# follow-up). Find them with
#   grep -rlzP 'cfg_attr\(\s*not\(debug_assertions\),\s*ignore' tests
# The atem binary's debug-only unit tests run in shard 2 (UNITS_SHARD), each by its exact
# name: the shard fails unless every one of them ran and passed.
#
# This file is the one place that lists them and their shards. Every shard first runs every
# guard (nothing is built before they pass):
#   - every test file with a debug-only ignore is in a shard;
#   - each binary is in exactly one shard, and each has its tests/<binary>.rs;
#   - every debug-only unit test in src is in UNITS.
# The shards are balanced by the binaries' run times on CI (minutes, December 2026; the rest
# take about 0): shard 1 runtime_fixtures 3.8, service_suspended 1.2, r9_push 0.9,
# r9_multi_device 0.7, host_features 0.5, host_mail 0.3, native_mail 0.3, r9_services 0.2,
# custody_unlock 0.1, r9_two_hosts 0.1; shard 2 control_feed 2.3, host_work 1.1, delegated
# 0.8, custody 0.6, collab 0.5, r9_revoked 0.3, cred_read 0.3, host_senders 0.2, and the
# debug-only unit tests' build and run 2.3 (cred_agent_binary has no debug-only test since
# unlock custody's cutover: it runs in the release job). Put a new binary where it keeps
# them even.
#
#   <shard>     1 or 2
#   --dry-run   run the guards, print the shard's binaries (and unit tests) and the cargo
#               commands; build and run nothing
#
# The logs (debug-hook-tests-<shard>.log, debug-unit-tests.log) go to the current directory.
# Needs bash, GNU grep (-P) and GNU awk, as on the Linux runner; cargo unless --dry-run.
set -euo pipefail

SHARD_1=(runtime_fixtures_binary service_suspended_binary r9_push_binary
         r9_multi_device_binary host_features_binary host_mail_binary native_mail_binary
         r9_services_binary custody_unlock_binary r9_two_hosts_binary membership_binary
         worker_binary runtime_build_binary)
SHARD_2=(control_feed_binary host_work_binary delegated_binary custody_binary collab_binary
         r9_revoked_binary cred_read_binary host_senders_binary custody_plumbing_binary)
SHARDS=2

# The atem binary's debug-only unit tests (`#[cfg(debug_assertions)]`, so the release run
# doesn't even build them, or ignored in release with `cfg_attr(not(debug_assertions),
# ignore)`), run in this shard.
UNITS=(runtime::host_bridge::tests::the_drive_hook_plays_host_works_side_through_the_bridge
       runtime::test_hooks::tests::chat_paste_hook_is_off_without_its_variable
       runtime::test_hooks::tests::hook_events_are_not_kept_without_their_variable)
UNITS_SHARD=2

usage() { echo "usage: $0 <1|2> [--dry-run]" >&2; exit 2; }
shard=""
dry_run=false
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=true ;;
    1 | 2) [ -z "$shard" ] || usage; shard="$arg" ;;
    *) usage ;;
  esac
done
[ -n "$shard" ] || usage
cd "$(dirname "$0")/.."

# Each binary is in exactly one shard, and is a test target.
all=("${SHARD_1[@]}" "${SHARD_2[@]}")
for t in "${all[@]}"; do
  n=0
  for u in "${all[@]}"; do [ "$u" = "$t" ] && n=$((n + 1)); done
  if [ "$n" -ne 1 ]; then
    echo "::error::$t is listed $n times; put it in exactly one shard of scripts/ci-debug-hooks.sh"
    exit 1
  fi
  if [ ! -f "tests/$t.rs" ]; then
    echo "::error::$t is in a shard but tests/$t.rs doesn't exist; take it out of scripts/ci-debug-hooks.sh"
    exit 1
  fi
done

# Every binary with a debug-only ignore is in a shard.
for f in $(grep -rlzP 'cfg_attr\(\s*not\(debug_assertions\),\s*ignore' tests); do
  t=$(basename "$f" .rs)
  if [[ " ${all[*]} " != *" $t "* ]]; then
    echo "::error::$t has debug-only tests; add it to a shard in scripts/ci-debug-hooks.sh"
    exit 1
  fi
done

# Every debug-only unit test in src is in UNITS: a test fn whose attributes (the lines above
# it, doc comments included) say either form. Gate tests one by one: a test in a debug-only
# module isn't seen.
found=$(find src -name '*.rs' -print0 | xargs -0 awk '
  /^[[:space:]]*(pub(\([^)]*\))?[[:space:]]+)?(async[[:space:]]+)?fn[[:space:]]+[A-Za-z0-9_]+/ {
    if ((attrs ~ /cfg\([[:space:]]*debug_assertions[[:space:]]*\)/ ||
         attrs ~ /cfg_attr\([[:space:]]*not\([[:space:]]*debug_assertions[[:space:]]*\)[[:space:]]*,[[:space:]]*ignore/) &&
        attrs ~ /#\[(tokio::)?test[]( ]/) {
      sub(/^.*fn[[:space:]]+/, ""); sub(/[^A-Za-z0-9_].*$/, ""); print
    }
    attrs = ""; next
  }
  /^[[:space:]]*$/ || /[;{}][[:space:]]*$/ { attrs = ""; next }
  { attrs = attrs " " $0 }')
for n in $found; do
  if [[ " ${UNITS[*]} " != *"::$n "* ]]; then
    echo "::error::$n is a debug-only unit test; add it to UNITS in scripts/ci-debug-hooks.sh"
    exit 1
  fi
done

case "$shard" in
  1) bins=("${SHARD_1[@]}") ;;
  2) bins=("${SHARD_2[@]}") ;;
esac
units=()
[ "$shard" = "$UNITS_SHARD" ] && units=("${UNITS[@]}")
args=()
for t in "${bins[@]}"; do args+=(--test "$t"); done

if $dry_run; then
  echo "shard $shard of $SHARDS: ${#bins[@]} test binaries, ${#units[@]} unit tests (guards passed)"
  printf '  %s\n' "${bins[@]}"
  [ ${#units[@]} -eq 0 ] || printf '  %s\n' "${units[@]}"
  echo "cargo test --no-fail-fast ${args[*]} -- --format pretty"
  [ ${#units[@]} -eq 0 ] || echo "cargo test --bin atem -- --exact --format pretty ${units[*]}"
  exit 0
fi

log="debug-hook-tests-$shard.log"
cargo test --no-fail-fast "${args[@]}" -- --format pretty 2>&1 | tee "$log"
ignored=$(grep -E '^test .* \.\.\. ignored' "$log" | grep -vF 'ignored, local link follow-up:' || true)
if [ -n "$ignored" ]; then
  printf '%s\n' "$ignored"
  echo "::error::tests were ignored in the debug build"
  exit 1
fi

[ ${#units[@]} -gt 0 ] || exit 0
cargo test --bin atem -- --exact --format pretty "${units[@]}" 2>&1 | tee debug-unit-tests.log
for u in "${units[@]}"; do
  if ! grep -qxF "test $u ... ok" debug-unit-tests.log; then
    echo "::error::$u did not run in the debug build"
    exit 1
  fi
done
if ! grep -qE "^test result: ok\. ${#units[@]} passed;" debug-unit-tests.log; then
  echo "::error::the debug-only unit tests did not all run"
  exit 1
fi
