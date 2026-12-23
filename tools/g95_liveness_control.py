#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""g95_liveness_control.py — positive control: can the service reader see LIVE CPU
writes in the 0x08 RAM region?

Takes two captures of a window (default 0x089B0000-0x089C0000, the postboot5
.data/copy region) a few seconds apart and compares them. On 2026-12-23 this
proved the reader is write-coherent with the CPU: the two liveview counter
words (0x089B8658, 0x089B87D0) changed between captures while everything else
was byte-identical. That killed the cache-coherency hypothesis for the
menu-state struct zero-reads (resolved 2026-12-23: service force-enable /
struct unused — see docs/analysis-notes.md).

READ-ONLY: invokes g95_usb_probe_windows.py --capture only. The write path is
unreachable from here by construction.

Usage:
    python g95_liveness_control.py                       # default window, 15 s gap
    python g95_liveness_control.py --start 0x089B0000 --end 0x089C0000 --gap 20
    python g95_liveness_control.py --counters 0x089B8658 0x089B87D0
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import subprocess
import sys
import time
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "g95_usb_probe_windows.py"


def capture(start: int, end: int):
    proc = subprocess.run([sys.executable, str(TOOL), "--capture", hex(start), hex(end)],
                          capture_output=True, text=True, timeout=300)
    out = proc.stdout + proc.stderr
    for line in out.splitlines():
        if line.startswith("session: "):
            d = Path(line.split("session: ")[1]).parent
            return d, (d / "memory.bin").read_bytes()
    raise RuntimeError("no session dir found:\n" + out[-800:])


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--start", type=lambda s: int(s, 0), default=0x089B0000)
    ap.add_argument("--end", type=lambda s: int(s, 0), default=0x089C0000)
    ap.add_argument("--gap", type=int, default=15, help="seconds between captures")
    ap.add_argument("--counters", type=lambda s: int(s, 0), nargs="*", default=[],
                    help="absolute addresses of words expected to change (liveview counters)")
    args = ap.parse_args()

    d1, a = capture(args.start, args.end)
    print(f"capture 1: {d1.name}  sha256 {hashlib.sha256(a).hexdigest()[:16]}")
    time.sleep(args.gap)
    d2, b = capture(args.start, args.end)
    print(f"capture 2: {d2.name}  sha256 {hashlib.sha256(b).hexdigest()[:16]}")

    nz_a = sum(1 for i in range(0, len(a), 1024) if a[i:i+1024] != bytes(1024))
    nz_b = sum(1 for i in range(0, len(b), 1024) if b[i:i+1024] != bytes(1024))
    print(f"non-zero 1KiB blocks: cap1 {nz_a}/{len(a)//1024}, cap2 {nz_b}/{len(b)//1024}")

    live_changed = False
    for addr in args.counters:
        off = addr - args.start
        if not (0 <= off <= len(a) - 4):
            print(f"counter {addr:#010x}: OUTSIDE window — skipped")
            continue
        va, vb = struct.unpack("<I", a[off:off+4])[0], struct.unpack("<I", b[off:off+4])[0]
        if va != vb:
            live_changed = True
        print(f"counter {addr:#010x}: {va:#010x} -> {vb:#010x}  "
              f"{'CHANGED (live writes visible!)' if va != vb else 'static'}")

    diffs = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
    print(f"differing bytes between captures: {len(diffs)}")
    for i in diffs[:12]:
        print(f"   +0x{i:05x} (runtime {args.start + i:#010x}): {a[i]:02x} -> {b[i]:02x}")

    if diffs or live_changed:
        print("\nCONTROL VERDICT: reader SEES live CPU writes — any all-zero window is genuine.")
    else:
        print("\nCONTROL VERDICT: no live-write visibility in this window — inconclusive "
              "(liveview may be paused, e.g. USB-connection screen, or window is static).")


if __name__ == "__main__":
    main()
