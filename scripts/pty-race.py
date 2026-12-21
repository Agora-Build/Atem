#!/usr/bin/env python3
"""TEMPORARY (PTY exhaustion diagnosis): tries to make macOS fail a PTY open
far below kern.tty.ptmx_max.

XNU keeps PTYs in a vector that grows by 16 slots (bsd/kern/tty_ptmx.c). An
open of /dev/ptmx picks its minor first (`ptmx_clone`: the first free slot,
or one past the end when every slot is taken), then allocates it
(`ptmx_get_ioctl`), which grows the vector only if no slot is free *then*.
If a PTY is freed in between, the minor one past the end is "out of range"
and the open fails with ENXIO ("Device not configured").

Here the machine's PTY count is held at a multiple of 16 while two
processes hand one PTY back and forth (one closes while the other opens,
released together by a barrier), level after level. Counts the opens that
fail, by errno, then prints what the kernel logged about ptmx.

usage: pty-race.py [HANDOFFS PER LEVEL] [TOP LEVEL]
"""
import errno
import os
import re
import subprocess
import sys
import time
from multiprocessing import Barrier, Process, Queue


def machine_ptys():
    if os.path.exists("/proc/sys/kernel/pty/nr"):
        with open("/proc/sys/kernel/pty/nr") as f:
            return int(f.read())
    return sum(1 for n in os.listdir("/dev") if re.fullmatch(r"ttys\d+", n))


def swapper(me, rounds, barrier, out):
    """Hands one PTY with the other swapper: on even rounds swapper 0 holds
    it and closes it as swapper 1 opens one, on odd rounds the reverse."""
    held = os.openpty() if me == 0 else None
    fails = {}
    for r in range(rounds):
        barrier.wait()
        closer = r % 2
        if closer == me:
            if held:
                os.close(held[1])
                os.close(held[0])
                held = None
        else:
            try:
                held = os.openpty()
            except OSError as e:
                name = errno.errorcode.get(e.errno, str(e.errno))
                fails[name] = fails.get(name, 0) + 1
        barrier.wait()
    if held:
        os.close(held[1])
        os.close(held[0])
    out.put(fails)


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    top = int(sys.argv[2]) if len(sys.argv) > 2 else 160
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 2 * top + 64
    if soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(want, hard), hard))
    start = time.strftime("%Y-%m-%d %H:%M:%S")
    held = []
    fails = {}
    levels = 0
    level = 16
    while level <= top:
        # The machine at level - 1 with this process's PTYs (the swappers add
        # one): other processes move the count too, so it's approximate.
        while machine_ptys() < level - 1:
            master, slave = os.openpty()
            # The master alone keeps the PTY (and spares descriptors).
            os.close(slave)
            held.append(master)
        if machine_ptys() > level - 1:
            level += 16
            continue
        out = Queue()
        barrier = Barrier(2)
        procs = [Process(target=swapper, args=(i, rounds, barrier, out)) for i in range(2)]
        for p in procs:
            p.start()
        for _ in procs:
            for k, v in out.get().items():
                fails[k] = fails.get(k, 0) + v
        for p in procs:
            p.join()
        levels += 1
        level += 16
    for master in held:
        os.close(master)
    print(
        f"[pty-race] {levels} levels up to {top} PTYs, {rounds} handoffs each: failed opens: {fails or 'none'}",
        flush=True,
    )
    if sys.platform == "darwin":
        log = subprocess.run(
            ["log", "show", "--start", start, "--predicate", 'eventMessage CONTAINS "ptmx"', "--style", "compact"],
            capture_output=True,
            text=True,
        ).stdout
        lines = [line for line in log.splitlines() if "ptmx" in line]
        kinds = {}
        for line in lines:
            if "out of range" in line:
                key = "minor number out of range"
            elif "ptmx_max" in line:
                key = "ptmx_max limit"
            else:
                key = line[-80:]
            kinds[key] = kinds.get(key, 0) + 1
        print(f"[pty-race] kernel log lines about ptmx: {kinds or 'none'}", flush=True)
        for line in lines[:5]:
            print(f"[pty-race]   {line}", flush=True)


if __name__ == "__main__":
    main()
