#!/usr/bin/env python3
"""TEMPORARY (PTY exhaustion diagnosis): runs a test binary and samples, every
0.5 s, how many PTYs the machine has allocated (/dev/ttysN nodes on macOS,
/proc/sys/kernel/pty/nr on Linux) and how many PTY descriptors the test
process holds. Each test output line is prefixed with the elapsed time and
the current counts. When the machine-wide count passes a new multiple of 50,
the PTY holders are listed (lsof).

usage: pty-diag.py BINARY [ARGS...]
"""
import os
import re
import subprocess
import sys
import threading
import time

T0 = time.time()
STATE = {"nodes": 0, "fds": 0, "peak_nodes": 0, "peak_fds": 0, "dumped": 0}
LOCK = threading.Lock()


def nodes():
    if os.path.exists("/proc/sys/kernel/pty/nr"):
        with open("/proc/sys/kernel/pty/nr") as f:
            return int(f.read())
    return sum(1 for n in os.listdir("/dev") if re.fullmatch(r"ttys\d+", n))


def fds(pid):
    try:
        out = subprocess.run(
            ["lsof", "-nP", "-p", str(pid)], capture_output=True, text=True, timeout=10
        ).stdout
    except Exception:
        return -1
    return sum(1 for line in out.splitlines() if "/dev/ttys" in line or "/dev/ptmx" in line or "/dev/pts/" in line)


def holders():
    try:
        out = subprocess.run(["lsof", "-nP"], capture_output=True, text=True, timeout=60).stdout
    except Exception as e:
        return f"lsof failed: {e}"
    counts = {}
    for line in out.splitlines():
        if "/dev/ttys" in line or "/dev/ptmx" in line or "/dev/pts/" in line:
            parts = line.split()
            key = f"{parts[0]} pid={parts[1]}"
            counts[key] = counts.get(key, 0) + 1
    return ", ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:40])


def sampler(pid, done):
    while not done.is_set():
        n, f = nodes(), fds(pid)
        with LOCK:
            STATE["nodes"], STATE["fds"] = n, f
            STATE["peak_nodes"] = max(STATE["peak_nodes"], n)
            STATE["peak_fds"] = max(STATE["peak_fds"], f)
            dump = n // 50 > STATE["dumped"]
            if dump:
                STATE["dumped"] = n // 50
        print(f"[pty-diag {time.time() - T0:7.1f}s] machine PTYs {n}, test process PTY fds {f}", flush=True)
        if dump:
            print(f"[pty-diag {time.time() - T0:7.1f}s] holders: {holders()}", flush=True)
        time.sleep(0.5)


def main():
    if sys.platform == "darwin":
        print("[pty-diag] kern.tty.ptmx_max:", subprocess.run(["sysctl", "-n", "kern.tty.ptmx_max"], capture_output=True, text=True).stdout.strip(), flush=True)
    base = nodes()
    print(f"[pty-diag] machine PTYs before: {base}; holders: {holders()}", flush=True)
    proc = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
    done = threading.Event()
    th = threading.Thread(target=sampler, args=(proc.pid, done), daemon=True)
    th.start()
    for line in proc.stdout:
        with LOCK:
            n, f = STATE["nodes"], STATE["fds"]
        sys.stdout.write(f"{time.time() - T0:7.1f} [{n:4} {f:4}] {line}")
        sys.stdout.flush()
    rc = proc.wait()
    done.set()
    th.join()
    time.sleep(2)
    print(f"[pty-diag] PEAK machine PTYs {STATE['peak_nodes']} (before: {base}), PEAK test process PTY fds {STATE['peak_fds']}; after exit: {nodes()}; holders: {holders()}", flush=True)
    sys.exit(rc)


main()
