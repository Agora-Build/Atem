#!/usr/bin/env bash
# Usage: scripts/package-atem-client-bindings.sh <version> <output-dir> [wasm] [kotlin] [android]
#        (no kind: wasm and kotlin)
#
# The production atem-client binding packages for Astation (no test
# features: `software-keys`, `test-vectors` and `host` are never in them),
# each with a source pin and SHA-256 sums:
#
#   wasm    atem-client-<version>-wasm.tar.gz: the release wasm-bindgen
#           build (feature `wasm` only) for `web/`, `nodejs/` and `bundler/`
#           (atem_client_ffi.js, atem_client_ffi_bg.wasm, .d.ts)
#   kotlin  atem-client-<version>-kotlin-jvm-<platform>.tar.gz: the
#           UniFFI-generated Kotlin (src/uniffi/atem_client_ffi/
#           atem_client_ffi.kt), the release JNA library for this machine
#           (<platform>/libatem_client_ffi.so|.dylib, platform as JNA names
#           it), and atem-client-ffi-<version>.jar (the compiled bindings with
#           the library inside, when KOTLINC and JNA_JAR are given)
#   android atem-client-<version>-android.zip: atem-client-android/
#           jniLibs/<abi>/libatem_client_ffi.so for arm64-v8a, armeabi-v7a
#           and x86_64 (release cdylib, default features, linked by the
#           NDK's clang for API level ANDROID_API, 16 KB LOAD alignment),
#           kotlin/uniffi/atem_client_ffi/atem_client_ffi.kt (the same
#           UniFFI Kotlin as the JVM package; it loads the library through
#           JNA, so the app adds net.java.dev.jna:jna:<v>@aar) and
#           README.txt. Each library's ELF class, machine and LOAD alignment
#           are checked before it is packaged.
#
# Next to them: the shared host-work vectors (atem-client-<version>-host-work-
# {requests,items,schedules,prompt-framing,framing-size,framing-host-result}-v1.json),
# atem-client-<version>-SOURCE.json
# (commit, crate versions, features, toolchains; scripts/atem-client-source-pin.sh)
# and atem-client-<version>-SHA256SUMS.txt over every file. Archives are
# deterministic (sorted, mtime 0, numeric owner 0, gzip -n).
# The Apple package is scripts/package-atem-client-apple.sh (macOS). This
# script needs GNU tar and coreutils (Linux; CI runs it on ubuntu-latest).
#
# Toolchains are passed in, as for the conformance script:
#   WASM_BINDGEN  wasm-bindgen CLI, exactly the version the crate pins
#   KOTLINC, JNA_JAR  optional: the jar is built only with both
#   ANDROID_NDK_HOME  android: the NDK; EXPECT_NDK (optional): the
#                     Pkg.Revision it must have (CI pins it)
#   ANDROID_API       android: the minimum API level (default 24)
#   JNA_VERSION       android: the JNA version README.txt names (optional)
set -euo pipefail
VERSION="$1"
OUT="$2"
# A relative <output-dir> is the caller's, not the repository root's (the
# script changes to the root below).
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
shift 2
kinds=("$@")
[ ${#kinds[@]} -eq 0 ] && kinds=(wasm kotlin)
want() { local k; for k in "${kinds[@]}"; do [ "$k" = "$1" ] && return 0; done; return 1; }
cd "$(dirname "$0")/.."
ROOT=$(pwd)
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FILES=()
TOOLS=()
FEATURES=()

archive() { # archive <name.tar.gz> <dir> <entry>
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$2" -cf - "$3" \
    | gzip -n -9 >"$OUT/$1"
  FILES+=("$1")
}

if want wasm; then
  : "${WASM_BINDGEN:?set WASM_BINDGEN to the wasm-bindgen CLI (0.2.101)}"
  PINNED=$(sed -n 's/^wasm-bindgen = { version = "=\([0-9.]*\)".*/\1/p' crates/atem-client-ffi/Cargo.toml)
  GOT=$("$WASM_BINDGEN" --version | awk '{print $2}')
  [ "$GOT" = "$PINNED" ] || { echo "wasm-bindgen CLI $GOT, the crate pins $PINNED" >&2; exit 1; }
  cargo build -p atem-client-ffi --target wasm32-unknown-unknown --release \
    --no-default-features --features wasm
  WASM="$TARGET/wasm32-unknown-unknown/release/atem_client_ffi.wasm"
  PKG="$WORK/atem-client-wasm"
  for t in web nodejs bundler; do
    "$WASM_BINDGEN" --target "$t" --out-dir "$PKG/$t" "$WASM"
  done
  archive "atem-client-${VERSION}-wasm.tar.gz" "$WORK" atem-client-wasm
  TOOLS+=("wasm-bindgen-cli=$GOT")
  FEATURES+=("wasm: --no-default-features --features wasm")
fi

if want kotlin; then
  HOST=$(rustc -vV | sed -n 's/^host: //p')
  case "$HOST" in
    x86_64-unknown-linux-gnu) PLATFORM=linux-x86-64; LIB=libatem_client_ffi.so ;;
    aarch64-unknown-linux-gnu) PLATFORM=linux-aarch64; LIB=libatem_client_ffi.so ;;
    aarch64-apple-darwin) PLATFORM=darwin-aarch64; LIB=libatem_client_ffi.dylib ;;
    x86_64-apple-darwin) PLATFORM=darwin-x86-64; LIB=libatem_client_ffi.dylib ;;
    *) echo "kotlin: no JNA platform for $HOST" >&2; exit 1 ;;
  esac
  # Kotlin is generated from a build with the shipped exports (`bindgen`
  # adds only the generator); the library is the release build.
  cargo build -p atem-client-ffi --features bindgen
  cargo build -p atem-client-ffi --release
  PKG="$WORK/atem-client-kotlin-jvm"
  mkdir -p "$PKG/src" "$PKG/$PLATFORM"
  "$TARGET/debug/uniffi-bindgen" generate --no-format --library "$TARGET/debug/$LIB" \
    --language kotlin --out-dir "$PKG/src"
  cp "$TARGET/release/$LIB" "$PKG/$PLATFORM/"
  if [ -n "${KOTLINC:-}" ] && [ -n "${JNA_JAR:-}" ]; then
    mkdir -p "$WORK/classes"
    "$KOTLINC" -nowarn -cp "$JNA_JAR" -d "$WORK/classes" \
      "$PKG/src/uniffi/atem_client_ffi/atem_client_ffi.kt"
    mkdir -p "$WORK/classes/$PLATFORM"
    cp "$TARGET/release/$LIB" "$WORK/classes/$PLATFORM/"
    # Deterministic jar: sorted entries, fixed times.
    (cd "$WORK/classes" && find . -type f | LC_ALL=C sort | sed 's|^\./||' >"$WORK/entries" \
      && touch -d @0 $(cat "$WORK/entries") \
      && rm -f "$PKG/atem-client-ffi-${VERSION}.jar" \
      && zip -q -X -D "$PKG/atem-client-ffi-${VERSION}.jar" -@ <"$WORK/entries")
    TOOLS+=("kotlinc=$("$KOTLINC" -version 2>&1 | sed -n 's/.*kotlinc-jvm \([^ ]*\).*/\1/p')")
    TOOLS+=("jna=$(basename "$JNA_JAR" .jar | sed 's/^jna-//')")
  fi
  FEATURES+=("kotlin: default (uniffi)")
  archive "atem-client-${VERSION}-kotlin-jvm-${PLATFORM}.tar.gz" "$WORK" atem-client-kotlin-jvm
fi

if want android; then
  : "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK}"
  API=${ANDROID_API:-24}
  NDK_REV=$(sed -n 's/^Pkg.Revision *= *//p' "$ANDROID_NDK_HOME/source.properties")
  [ -n "$NDK_REV" ] || { echo "android: no Pkg.Revision in $ANDROID_NDK_HOME/source.properties" >&2; exit 1; }
  if [ -n "${EXPECT_NDK:-}" ] && [ "$NDK_REV" != "$EXPECT_NDK" ]; then
    echo "android: NDK $NDK_REV, expected $EXPECT_NDK" >&2
    exit 1
  fi
  [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] \
    || { echo "android: packaged on Linux x86_64 only" >&2; exit 1; }
  TC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
  READELF="$TC/llvm-readelf"
  # The Kotlin is generated from the host build, as for the JVM package.
  cargo build -p atem-client-ffi --features bindgen
  PKG="$WORK/atem-client-android"
  mkdir -p "$PKG/kotlin"
  "$TARGET/debug/uniffi-bindgen" generate --no-format --library "$TARGET/debug/libatem_client_ffi.so" \
    --language kotlin --out-dir "$PKG/kotlin"
  # abi, Rust target, NDK clang prefix, ELF class, ELF machine (readelf -h)
  while read -r ABI TRIPLE CLANG CLASS MACHINE; do
    T_UP=$(echo "$TRIPLE" | tr 'a-z-' 'A-Z_')
    T_LO=$(echo "$TRIPLE" | tr '-' '_')
    export "CARGO_TARGET_${T_UP}_LINKER=$TC/${CLANG}${API}-clang"
    export "CC_${T_LO}=$TC/${CLANG}${API}-clang" "AR_${T_LO}=$TC/llvm-ar"
    # Only the cdylib, its LOAD segments 16 KB aligned (Google Play requires
    # it for 64-bit libraries; it also loads on 4 KB devices).
    cargo rustc -p atem-client-ffi --lib --release --target "$TRIPLE" --crate-type cdylib \
      -- -C link-arg=-Wl,-z,max-page-size=16384
    SO="$TARGET/$TRIPLE/release/libatem_client_ffi.so"
    # Outputs captured whole before grep (no `| grep -q` under pipefail).
    HDR=$("$READELF" -hW "$SO")
    grep -Eq "^ *Class: +$CLASS\$" <<<"$HDR" \
      || { echo "android $ABI: not $CLASS" >&2; echo "$HDR" >&2; exit 1; }
    grep -Eq "^ *Machine: +$MACHINE\$" <<<"$HDR" \
      || { echo "android $ABI: not $MACHINE" >&2; echo "$HDR" >&2; exit 1; }
    SYMS=$("$READELF" --dyn-syms -W "$SO")
    # Never in an Android build, as check-atem-client-packages.sh checks too:
    # test-only exports and the `host` role's. The same list as there.
    if grep -qiE 'sign_seen|admit_carrier|software_?key|framing_render_for_vectors|seal_envelope|open_envelope|seal_result|accept_result|mail_?fields_?data|field_seal_with_nonce|group_repos_build_with_salt|group_repos_seal_with_nonce|cred_seal_with_nonce|cred_seal_grant_with_ikm|seal_native_envelope_with_ikm|open_native_envelope|native_?fields_?data|native_?verdict_?info|native_?closed_?data|custody_seal_copy|sign_unlock_hint|sign_unlock_resolved_hint|unlock_get_read|unlock_answer_read|sign_cred_request_hint|sign_cred_request_resolved_hint|cred_request_json|creds_request_read|cred_requests_result_message|cred_answer_result_message|host_lock_result_message|cred_state_json|cred_state_read|machine_proof_input|machine_proof_signed|unlock_pending_message|with_ikm' <<<"$SYMS"; then
      echo "android $ABI: a test-only or host-role symbol is exported" >&2
      exit 1
    fi
    PHDRS=$("$READELF" -lW "$SO")
    ALIGNS=$(awk '$1 == "LOAD" {print $NF}' <<<"$PHDRS" | sort -u)
    [ "$ALIGNS" = 0x4000 ] \
      || { echo "android $ABI: LOAD alignment '$ALIGNS', need 0x4000 (16 KB)" >&2; exit 1; }
    mkdir -p "$PKG/jniLibs/$ABI"
    cp "$SO" "$PKG/jniLibs/$ABI/"
  done <<'ABIS'
arm64-v8a aarch64-linux-android aarch64-linux-android ELF64 AArch64
armeabi-v7a armv7-linux-androideabi armv7a-linux-androideabi ELF32 ARM
x86_64 x86_64-linux-android x86_64-linux-android ELF64 Advanced.Micro.Devices.X86-64
ABIS
  cat >"$PKG/README.txt" <<README
atem-client ${VERSION} for Android (the atem-session r9 client core).
jniLibs/  libatem_client_ffi.so for arm64-v8a, armeabi-v7a and x86_64
          (minSdk ${API}, LOAD segments 16 KB aligned): src/main/jniLibs/.
kotlin/   the UniFFI Kotlin bindings (package uniffi.atem_client_ffi), added
          to the app's sources. They load the library through JNA:
          implementation("net.java.dev.jna:jna:${JNA_VERSION:-<version>}@aar")
Check this archive against atem-client-${VERSION}-SHA256SUMS.txt and the
source pin atem-client-${VERSION}-SOURCE.json.
README
  # Deterministic zip: sorted entries, one fixed time, no extra attributes.
  (cd "$WORK" && find atem-client-android -type f | LC_ALL=C sort >"$WORK/android-entries" \
    && TZ=UTC touch -d '1980-01-01 00:00:00' $(cat "$WORK/android-entries") \
    && rm -f "$OUT/atem-client-${VERSION}-android.zip" \
    && TZ=UTC zip -q -X -D "$OUT/atem-client-${VERSION}-android.zip" -@ <"$WORK/android-entries")
  FILES+=("atem-client-${VERSION}-android.zip")
  TOOLS+=("android-ndk=$NDK_REV")
  FEATURES+=("android: default (uniffi), cdylib, minSdk $API, -z max-page-size=16384")
fi

PIN="atem-client-${VERSION}-SOURCE.json"
./scripts/atem-client-source-pin.sh "$OUT/$PIN" "$(IFS=,; echo "${kinds[*]}")" \
  "$(printf '%s\n' "${FEATURES[@]}" | paste -sd ';' - | sed 's/;/; /g')" \
  ${TOOLS[@]+"${TOOLS[@]}"}
FILES+=("$PIN")
WORK_VECTOR="atem-client-${VERSION}-host-work-requests-v1.json"
cp designs/protocol/fixtures/host-work/requests-v1.json "$OUT/$WORK_VECTOR"
FILES+=("$WORK_VECTOR")
# v0.20.0's items (designs/messages-and-tasks.md): statuses, reasons,
# receipts, addresses, targets, the seven requests and the activity list.
ITEMS_VECTOR="atem-client-${VERSION}-host-work-items-v1.json"
cp designs/protocol/fixtures/host-work/items-v1.json "$OUT/$ITEMS_VECTOR"
FILES+=("$ITEMS_VECTOR")
# Schedules (designs/messages-and-tasks.md §16): a schedule and its runs, the
# four requests and `schedule_changed`.
SCHEDULES_VECTOR="atem-client-${VERSION}-host-work-schedules-v1.json"
cp designs/protocol/fixtures/host-work/schedules-v1.json "$OUT/$SCHEDULES_VECTOR"
FILES+=("$SCHEDULES_VECTOR")
REPOS_VECTOR="atem-client-${VERSION}-groups-group-repos-v1.json"
cp designs/protocol/fixtures/groups/group-repos-v1.json "$OUT/$REPOS_VECTOR"
FILES+=("$REPOS_VECTOR")
ROWS_VECTOR="atem-client-${VERSION}-rows-rows-v1.json"
cp designs/protocol/fixtures/rows/rows-v1.json "$OUT/$ROWS_VECTOR"
FILES+=("$ROWS_VECTOR")
# Session descriptors and what a client reads from each (session-v1 §4;
# `last_message`, `model`, `models`, `sign_in`), for apps that decode them.
DESCRIPTOR_VECTOR="atem-client-${VERSION}-session-descriptors-v1.json"
cp designs/protocol/fixtures/session/descriptors-v1.json "$OUT/$DESCRIPTOR_VECTOR"
FILES+=("$DESCRIPTOR_VECTOR")
# Session submits with and without `deliver` and `files` (session-v1 §6,
# `chat.queue`, "Files"), for apps that build them.
SUBMIT_VECTOR="atem-client-${VERSION}-session-submit-v1.json"
cp designs/protocol/fixtures/session/submit-v1.json "$OUT/$SUBMIT_VECTOR"
FILES+=("$SUBMIT_VECTOR")
# Files in chat (session-v1 §6 "Files"): the limits, a described file's
# rules, a disk name's sent name and the messages.
CHAT_FILES_VECTOR="atem-client-${VERSION}-session-files-v1.json"
cp designs/protocol/fixtures/session/files-v1.json "$OUT/$CHAT_FILES_VECTOR"
FILES+=("$CHAT_FILES_VECTOR")
# An approval's card with questions or a plan, and its answer (session-v1
# §6a).
APPROVALS_VECTOR="atem-client-${VERSION}-session-approvals-v1.json"
cp designs/protocol/fixtures/session/approvals-v1.json "$OUT/$APPROVALS_VECTOR"
FILES+=("$APPROVALS_VECTOR")
# What is used of a host's machine (session-v1 R9.18): the `load` messages
# that read and those refused.
LOAD_VECTOR="atem-client-${VERSION}-session-load-v1.json"
cp designs/protocol/fixtures/session/load-v1.json "$OUT/$LOAD_VECTOR"
FILES+=("$LOAD_VECTOR")
# The owner's commands (session-v1 R9.19): the signed statement and the
# messages, read and refused.
COMMANDS_VECTOR="atem-client-${VERSION}-session-commands-v1.json"
cp designs/protocol/fixtures/session/commands-v1.json "$OUT/$COMMANDS_VECTOR"
FILES+=("$COMMANDS_VECTOR")
# A host's identity (designs/atem-identity.md): the atem_id rule (ASCII
# only) and the display_name rule, for apps that check or show them.
IDENTITY_VECTOR="atem-client-${VERSION}-session-identity-v1.json"
cp designs/protocol/fixtures/session/identity-v1.json "$OUT/$IDENTITY_VECTOR"
FILES+=("$IDENTITY_VECTOR")
FRAMING_VECTOR="atem-client-${VERSION}-host-work-prompt-framing-v1.json"
cp designs/protocol/fixtures/host-work/prompt-framing-v1.json "$OUT/$FRAMING_VECTOR"
FILES+=("$FRAMING_VECTOR")
FRAMING_SIZE_VECTOR="atem-client-${VERSION}-host-work-framing-size-v1.json"
cp designs/protocol/fixtures/host-work/framing-size-v1.json "$OUT/$FRAMING_SIZE_VECTOR"
FILES+=("$FRAMING_SIZE_VECTOR")
# The host-result header's prompts (another host's reply; III.2, II.4.4).
FRAMING_HOST_VECTOR="atem-client-${VERSION}-host-work-framing-host-result-v1.json"
cp designs/protocol/fixtures/host-work/framing-host-result-v1.json "$OUT/$FRAMING_HOST_VECTOR"
FILES+=("$FRAMING_HOST_VECTOR")
CONTROL_VECTOR="atem-client-${VERSION}-r9-vectors-host-work-control.json"
cp designs/protocol/fixtures/r9-vectors-host-work-control.json "$OUT/$CONTROL_VECTOR"
FILES+=("$CONTROL_VECTOR")
# The push hints (R9.9) and the
# delegated wire shapes (R9.14): apps and relays verify these strictly.
PUSH_VECTOR="atem-client-${VERSION}-r9-vectors-push-hint.json"
cp designs/protocol/fixtures/r9-vectors-push-hint.json "$OUT/$PUSH_VECTOR"
FILES+=("$PUSH_VECTOR")
WIRE_VECTOR="atem-client-${VERSION}-r9-vectors-delegated-wire.json"
cp designs/protocol/fixtures/r9-vectors-delegated-wire.json "$OUT/$WIRE_VECTOR"
FILES+=("$WIRE_VECTOR")
# Envelopes and results between hosts (host-work-v1 §11.5; planned).
MAIL_VECTOR="atem-client-${VERSION}-r9-vectors-host-envelope.json"
cp designs/protocol/fixtures/r9-vectors-host-envelope.json "$OUT/$MAIL_VECTOR"
FILES+=("$MAIL_VECTOR")
# A phone's native envelope for a host's native mailbox (offline-tasks.md §1).
NATIVE_VECTOR="atem-client-${VERSION}-r9-vectors-native-envelope.json"
cp designs/protocol/fixtures/r9-vectors-native-envelope.json "$OUT/$NATIVE_VECTOR"
FILES+=("$NATIVE_VECTOR")
# The Station calls and their refusals, byte for byte (host-work-v1 §11.4).
STATION_VECTOR="atem-client-${VERSION}-r9-vectors-station-calls.json"
cp designs/protocol/fixtures/r9-vectors-station-calls.json "$OUT/$STATION_VECTOR"
FILES+=("$STATION_VECTOR")
REQUIRED_VECTOR="atem-client-${VERSION}-r9-vectors-required-verifier.json"
cp designs/protocol/fixtures/r9-vectors-required-verifier.json "$OUT/$REQUIRED_VECTOR"
FILES+=("$REQUIRED_VECTOR")
# A member's signed verifier report (session-v1 R9.2, Astation #101).
REPORT_VECTOR="atem-client-${VERSION}-r9-vectors-verifier-report.json"
cp designs/protocol/fixtures/r9-vectors-verifier-report.json "$OUT/$REPORT_VECTOR"
FILES+=("$REPORT_VECTOR")
# A native manager's signer report (host-work-v1 §11.1, Astation #114).
SIGNER_VECTOR="atem-client-${VERSION}-r9-vectors-signer-report.json"
cp designs/protocol/fixtures/r9-vectors-signer-report.json "$OUT/$SIGNER_VECTOR"
FILES+=("$SIGNER_VECTOR")
# A native manager's Station binding proof (delegated host-work III.5 (b)).
BINDING_VECTOR="atem-client-${VERSION}-r9-vectors-station-binding.json"
cp designs/protocol/fixtures/r9-vectors-station-binding.json "$OUT/$BINDING_VECTOR"
FILES+=("$BINDING_VECTOR")
# A current manager's re-signed copy of a former manager's stop
# (host-work-v1 §11.1, condition (c); Astation #114).
COPY_VECTOR="atem-client-${VERSION}-r9-vectors-resigned-copy.json"
cp designs/protocol/fixtures/r9-vectors-resigned-copy.json "$OUT/$COPY_VECTOR"
FILES+=("$COPY_VECTOR")
# Account Credentials' formats (e2e-encryption.md "Credentials formats (build
# step 5)") and the device list their signer classes are judged against.
CRED_VECTOR="atem-client-${VERSION}-credentials-v1.json"
cp designs/protocol/fixtures/credentials/credentials-v1.json "$OUT/$CRED_VECTOR"
FILES+=("$CRED_VECTOR")
CRED_LIST_VECTOR="atem-client-${VERSION}-credentials-device-list-v1.json"
cp designs/protocol/fixtures/credentials/device-list-v1.json "$OUT/$CRED_LIST_VECTOR"
FILES+=("$CRED_LIST_VECTOR")
# The host lock statement (designs/credentials.md, "Lock by hand, and the off
# switch"), over that device list.
HOST_LOCK_VECTOR="atem-client-${VERSION}-credentials-host-lock-v1.json"
cp designs/protocol/fixtures/credentials/host-lock-v1.json "$OUT/$HOST_LOCK_VECTOR"
FILES+=("$HOST_LOCK_VECTOR")
# Credential requests, lock states and automatic unlock (designs/
# credentials.md "Requests", "Lock states", "Unlock"), over that list too.
CRED_REQUESTS_VECTOR="atem-client-${VERSION}-credentials-cred-requests-v1.json"
cp designs/protocol/fixtures/credentials/cred-requests-v1.json "$OUT/$CRED_REQUESTS_VECTOR"
FILES+=("$CRED_REQUESTS_VECTOR")
# Unlock custody's formats (e2e-encryption.md "Unlock custody (#234)"): the
# custody object, the Station's rule, unlock requests and grants, with
# their device list.
CUSTODY_VECTOR="atem-client-${VERSION}-custody-v1.json"
cp designs/protocol/fixtures/custody/custody-v1.json "$OUT/$CUSTODY_VECTOR"
FILES+=("$CUSTODY_VECTOR")
# The Station's acknowledgment fixtures (test 48), for Station builders.
for fixture in designs/protocol/fixtures/r9-control-ack-*.json; do
  ACK_FIXTURE="atem-client-${VERSION}-$(basename "$fixture")"
  cp "$fixture" "$OUT/$ACK_FIXTURE"
  FILES+=("$ACK_FIXTURE")
done
SUMS="atem-client-${VERSION}-SHA256SUMS.txt"
(cd "$OUT" && sha256sum "${FILES[@]}" >"$SUMS")
echo "Packaged into $OUT:"
(cd "$OUT" && ls -l "${FILES[@]}" "$SUMS")
