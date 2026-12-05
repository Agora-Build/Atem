#!/usr/bin/env bash
# Usage: scripts/package-dev-host.sh <version> <output-dir>
#
# NON-PRODUCTION TEST TOOLING. Packages one Atem dev host for the joint Part II run of host
# senders (scripts/dev-host/README.md): a DEBUG build of atem, so the delegated host-work test
# hook (ATEM_TEST_HOST_FEATURES, designs/agent-hosting.md §14) is compiled in, with env.sh,
# the scripted fake agent and the two profiles (p2-genie: the receiving host; p2-truck: the
# sending host). Built for the machine it runs on; CI (.github/workflows/dev-host.yml) runs it
# on Linux x86_64 and macOS arm64 from one commit. Never a release, never tagged.
#
#   atem-dev-host-NONPRODUCTION-<version>-<target>.tar.gz   unpack into an empty ROOT:
#     bin/atem             the debug build (mode 0755, mtime 0)
#     bin/fake-agent.py    tests/fixtures/approvals/fake-agent.py
#     env.sh, README.md    scripts/dev-host/
#     profiles/            scripts/dev-host/profiles/ (p2-genie, p2-truck)
#     SOURCE.json          the same file as below
#   atem-dev-host-NONPRODUCTION-<version>-<target>-SOURCE.json
#     commit, tree, tree_dirty, target, toolchain, features, atem_sha256 (bin/atem's SHA-256)
#   atem-dev-host-NONPRODUCTION-<version>-<target>-SHA256SUMS.txt
#
# The tarball is reproducible from the same files: names sorted, mtime 0, owner 0, fixed
# modes, gzip with no name or time (written by Python's tarfile and gzip, the same on Linux
# and macOS). Needs git, cargo, python3.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <version> <output-dir>" >&2; exit 2; }
VERSION="$1"
OUT="$2"
version_chars='^[A-Za-z0-9._+-]+$'
[[ $VERSION =~ $version_chars ]] || { echo "version: letters, digits and . _ + - only" >&2; exit 2; }
# A relative <output-dir> is the caller's, not the repository root's (the script changes to
# the root below).
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
cd "$(dirname "$0")/.."
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd -P)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

TARGET="$(rustc -vV | sed -n 's/^host: //p')"
[ -n "$TARGET" ] || { echo "no host target from rustc -vV" >&2; exit 1; }
PREFIX="atem-dev-host-NONPRODUCTION-${VERSION}-${TARGET}"

# The source: the commit, and whether the tree differs from it (a tracked change anywhere, or
# an untracked file, not ignored, among the build's inputs or in what this package ships).
COMMIT="$(git rev-parse HEAD)"
TREE="$(git rev-parse 'HEAD^{tree}')"
DIRTY=false
if [ -n "$(git status --porcelain --untracked-files=no)" ] ||
  [ -n "$(git status --porcelain --untracked-files=all -- src crates build.rs native \
    scripts/dev-host scripts/package-dev-host.sh tests/fixtures/approvals/fake-agent.py)" ]; then
  DIRTY=true
fi

# The debug build: the test hook exists only with debug assertions (release builds compile
# it out). Its path from cargo itself, wherever CARGO_TARGET_DIR points.
BUILD_COMMAND="cargo build --locked --bin atem"
ATEM_BIN="$(cargo build --locked --bin atem --message-format=json-render-diagnostics | python3 -I -c '
import json, sys
exe = ""
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "atem" \
            and "bin" in m["target"]["kind"] and m.get("executable"):
        exe = m["executable"]
print(exe)')"
[ -x "$ATEM_BIN" ] || { echo "cargo built no atem binary" >&2; exit 1; }

PKG="$WORK/pkg"
mkdir -p "$PKG/bin"
cp "$ATEM_BIN" "$PKG/bin/atem"
cp tests/fixtures/approvals/fake-agent.py "$PKG/bin/fake-agent.py"
cp scripts/dev-host/env.sh scripts/dev-host/README.md "$PKG/"
cp -R scripts/dev-host/profiles "$PKG/profiles"
ATEM_SHA="$(sha256_of "$PKG/bin/atem" | cut -d' ' -f1)"
ATEM_SIZE="$(wc -c <"$PKG/bin/atem" | tr -d ' ')"
FAKE_SHA="$(sha256_of "$PKG/bin/fake-agent.py" | cut -d' ' -f1)"

# What the binary needs of the host: the highest non-weak GLIBC_ version (Linux), the
# minimum macOS version (macOS).
NEEDS=""
case "$TARGET" in
  *-linux-*)
    if command -v readelf >/dev/null 2>&1; then
      NEEDS="glibc $(readelf -V "$PKG/bin/atem" | python3 -I -c '
import re, sys
best = None
for line in sys.stdin:
    m = re.search(r"Name: GLIBC_([0-9.]+)\s+Flags: none", line)
    if m:
        v = tuple(int(x) for x in m.group(1).split("."))
        best = max(best, v) if best else v
print(".".join(map(str, best)) if best else "unknown")') or newer (the highest non-weak GLIBC_ need in readelf -V)"
    fi ;;
  *-apple-darwin)
    if command -v otool >/dev/null 2>&1; then
      NEEDS="macOS $(otool -l "$PKG/bin/atem" | awk '/LC_BUILD_VERSION/ {b = 1} b && $1 == "minos" {print $2; exit}') or newer (LC_BUILD_VERSION minos)"
    fi ;;
esac

PIN="$OUT/${PREFIX}-SOURCE.json"
python3 -I - "$PIN" "$VERSION" "$COMMIT" "$TREE" "$DIRTY" "$TARGET" "$BUILD_COMMAND" "$NEEDS" \
  "$(rustc -V)" "$(cargo -V)" "$(python3 -V 2>&1)" "$ATEM_SHA" "$ATEM_SIZE" "$FAKE_SHA" \
  "${PREFIX}.tar.gz" <<'EOF'
import json, sys
(out, version, commit, tree, dirty, target, build_command, needs, rustc, cargo, python3,
 atem_sha, atem_size, fake_sha, tarball) = sys.argv[1:]
pin = {
    "artifact": "atem dev host (NON-PRODUCTION): a debug build of atem with the delegated "
                "host-work test hook compiled in, env.sh, the scripted fake agent and the "
                "p2-genie and p2-truck profiles (scripts/dev-host/README.md)",
    "version": version,
    "commit": commit,
    "tree": tree,
    "tree_dirty": dirty == "true",
    "target": target,
    "profile": "debug",
    "features": "debug build, test hook compiled in",
    "cargo_features": "default features (neither optional feature: real_rtm, openssl-vendored)",
    "build_command": build_command,
    "hook": "ATEM_TEST_HOST_FEATURES=host.delegated,host.alerts,host.senders (env.sh sets it)",
    "host_needs": needs,
    "toolchain": {"rustc": rustc, "cargo": cargo, "python3": python3},
    "atem_sha256": atem_sha,
    "atem_size": int(atem_size),
    "fake_agent_sha256": fake_sha,
    "tarball": tarball,
}
with open(out, "w") as f:
    json.dump(pin, f, indent=2, sort_keys=True)
    f.write("\n")
EOF
cp "$PIN" "$PKG/SOURCE.json"

TARBALL="$OUT/${PREFIX}.tar.gz"
python3 -I - "$PKG" "$TARBALL" <<'EOF'
import gzip, os, sys, tarfile
src, out = sys.argv[1], sys.argv[2]
EXECUTABLE = {"bin/atem", "bin/fake-agent.py", "env.sh"}
paths = []
for dirpath, dirnames, filenames in os.walk(src):
    for name in dirnames + filenames:
        paths.append(os.path.relpath(os.path.join(dirpath, name), src))
with open(out, "wb") as raw, \
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as gz, \
        tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
    for rel in sorted(paths):
        full = os.path.join(src, rel)
        info = tarfile.TarInfo(rel)
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        if os.path.isdir(full):
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            tar.addfile(info)
        else:
            info.size = os.path.getsize(full)
            info.mode = 0o755 if rel in EXECUTABLE else 0o644
            with open(full, "rb") as f:
                tar.addfile(info, f)
EOF

# The archive unpacked the way a host unpacks it: its bin/atem is the binary SOURCE.json pins.
CHECK="$WORK/unpacked"
mkdir -p "$CHECK"
tar xzf "$TARBALL" -C "$CHECK"
UNPACKED_SHA="$(sha256_of "$CHECK/bin/atem" | cut -d' ' -f1)"
[ "$UNPACKED_SHA" = "$ATEM_SHA" ] || { echo "unpacked bin/atem: $UNPACKED_SHA, not $ATEM_SHA" >&2; exit 1; }
VERSION_LINE="$(HOME="$WORK/home" XDG_RUNTIME_DIR="$WORK/run" "$CHECK/bin/atem" --version | head -n 1)"

SUMS="${PREFIX}-SHA256SUMS.txt"
(cd "$OUT" && sha256_of "${PREFIX}.tar.gz" "${PREFIX}-SOURCE.json" >"$SUMS")
echo "Packaged into $OUT (commit $COMMIT, tree_dirty $DIRTY):"
(cd "$OUT" && ls -l "${PREFIX}.tar.gz" "${PREFIX}-SOURCE.json" "$SUMS" && cat "$SUMS")
echo "bin/atem (unpacked): sha256 $UNPACKED_SHA, $ATEM_SIZE bytes"
echo "bin/atem --version (unpacked): $VERSION_LINE"
