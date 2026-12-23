#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""g95_sig_probe_session.py — staged READ-ONLY camera probe session.

Two goals, both read-only, in one camera session:

  Phase A — locate the G95 update-signature public key in the live RAM view.
            Captures the key/profile window at three candidate addresses and
            the updater .data profile-pointer slot at the same three forms.
            Expected values (docs/update-signature-analysis.md):
              key blob   sha256 0a2af073d57bbb188a2392e65cf9da6e4dc8db698d6fd98815684122699f8e6b
                         (64 B, LE x||y, P-256 on-curve verified) at window +0xF6
              profile    len 0x40 at window +0x18C, key pointer at window +0x190
              .data slot u32 0x0466B938 (flat) or 0x9466B938 (relocated) at
                         updater window +0x388 (0x0401AF88 link form)

  Phase B — Thread-1 struct discriminator. Captures 0x08A9C000-0x08A9E000
            (postboot5 menu-state BSS) BEFORE and AFTER forced cache pressure
            (burst shooting / 4K recording on the camera). Verdict:
              non-zero appears after  -> (c) cache coherency: live writes are
                                         dirty in cache, DMA reader saw boot zeros
              still all-zero          -> (a) service force-enable / struct unused
            All-zero 1KiB block sha256:
              5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef

SAFETY: this wrapper ONLY invokes g95_usb_probe_windows.py with --probe /
--capture (safe read ops 0x35/0x5c). The --write pipeline is NEVER reachable
from here by construction. Reads stop at the first error; no retries; no USB
reset; no driver changes. Camera must already be connected with the WinUSB
service interface (see run-install.ps1 in the workspace).

Usage:
    python g95_sig_probe_session.py --plan            # print plan, no USB
    python g95_sig_probe_session.py --phase-a         # key/profile captures
    python g95_sig_probe_session.py --phase-b before  # struct capture #1
    ... force cache pressure on the camera (burst/4K, keep power on) ...
    python g95_sig_probe_session.py --phase-b after   # struct capture #2 + verdict
    python g95_sig_probe_session.py --analyze         # re-analyze sessions offline
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "g95_usb_probe_windows.py"
WORKSPACE = Path(r"E:\Hermes\lumix-g95-research")
CAPTURES = WORKSPACE / "captures"
STATE = CAPTURES / "sig-probe-state.json"

KEY_SHA = "0a2af073d57bbb188a2392e65cf9da6e4dc8db698d6fd98815684122699f8e6b"
KEY_BLOB = bytes.fromhex(
    "843a0f25c11f4ab7eec246d11570f32787c9ad41e7a7404490b592c59c741436"
    "10149270cb810155ba237876a790baa605720d256df01da88c886c9240022904")
ZERO_SHA = "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
PROFILE_LINK = 0x0466B938          # flat link form of the profile struct
KEY_WINDOW_OFF = 0xF6              # key blob offset inside its 1 KiB window
PROFILE_LEN_OFF = 0x18C            # profile+0x54 (len=0x40)
PROFILE_PTR_OFF = 0x190            # profile+0x58 (key pointer)
DATA_SLOT_OFF = 0x388              # 0x0401AF88 inside window 0x0401AC00
STRUCT_START, STRUCT_END = 0x08A9C000, 0x08A9E000

# candidate address forms for the key/profile window and the updater .data window
# (runtime form first — corroborated by the Dec-14 capture at 0x9473FC00)
KEY_WINDOWS = [
    ("runtime",    0x9466B800),
    ("flat-link",  0x0466B800),
    ("gx80-alias", 0x8466B800),
]
DATA_WINDOWS = [
    ("runtime",    0x9401AC00),
    ("flat-link",  0x0401AC00),
    ("gx80-alias", 0x8401AC00),
]


def run_tool(extra_args, timeout=300):
    """Invoke the probe tool with read-only args ONLY. Returns (ok, stdout, session_dir)."""
    cmd = [sys.executable, str(TOOL)] + extra_args
    assert not any(a.startswith("--write") for a in cmd), "write path is forbidden here"
    print(f"$ {' '.join(cmd[1:])}", flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out, flush=True)
    m = re.search(r"^session:\s*(.+)$", out, re.M)
    session_dir = Path(m.group(1)).parent if m else None
    return proc.returncode == 0, out, session_dir


def capture_window(start, end):
    ok, out, sdir = run_tool(["--capture", hex(start), hex(end)])
    if not ok or sdir is None:
        return None
    mem = sdir / "memory.bin"
    if not mem.is_file():
        return None
    return {"start": start, "end": end, "dir": str(sdir),
            "sha256": hashlib.sha256(mem.read_bytes()).hexdigest(),
            "data": mem.read_bytes()}


def phase_a():
    results = []
    for label, base in KEY_WINDOWS:
        cap = capture_window(base, base + 0x400)
        if cap is None:
            print(f"  [!] key window {label} {base:#010x}: capture FAILED (continuing with next candidate)")
            continue
        blob = cap["data"][KEY_WINDOW_OFF:KEY_WINDOW_OFF + 64]
        found = blob == KEY_BLOB or KEY_BLOB in cap["data"]
        length = struct.unpack("<I", cap["data"][PROFILE_LEN_OFF:PROFILE_LEN_OFF + 4])[0]
        keyptr = struct.unpack("<I", cap["data"][PROFILE_PTR_OFF:PROFILE_PTR_OFF + 4])[0]
        results.append({"role": "key-window", "form": label, "addr": hex(base),
                        "key_blob_match": found,
                        "key_blob_sha_match": hashlib.sha256(blob).hexdigest() == KEY_SHA,
                        "profile_len_field": hex(length), "profile_len_ok": length == 0x40,
                        "profile_keyptr": hex(keyptr), "dir": cap["dir"]})
        print(f"  key window {label:9s} {base:#010x}: blob@+0xF6 match={found} "
              f"len@+0x18C={length:#x} keyptr@+0x190={keyptr:#010x}")
    for label, base in DATA_WINDOWS:
        cap = capture_window(base, base + 0x800)
        if cap is None:
            print(f"  [!] data window {label} {base:#010x}: capture FAILED (continuing with next candidate)")
            continue
        slot = struct.unpack("<I", cap["data"][DATA_SLOT_OFF:DATA_SLOT_OFF + 4])[0]
        results.append({"role": "data-slot-window", "form": label, "addr": hex(base),
                        "slot_value": hex(slot),
                        "slot_is_profile_ptr": slot in (PROFILE_LINK, 0x9466B938, 0x8466B938),
                        "dir": cap["dir"]})
        print(f"  data window {label:9s} {base:#010x}: slot@+0x388 = {slot:#010x} "
              f"(profile-ptr form: {slot in (PROFILE_LINK, 0x9466B938, 0x8466B938)})")
    verdict = {"phase": "A", "time": time.strftime("%F %T"), "results": results,
               "key_location": next((r for r in results
                                     if r["role"] == "key-window" and r["key_blob_match"]), None)}
    _save_verdict(verdict)
    hit = verdict["key_location"]
    if hit:
        print(f"\nVERDICT A: public key visible via {hit['form']} window "
              f"{hit['addr']} (session {hit['dir']})")
        print("  -> that address form is the live service-view of the key blob.")
        print("  -> NEXT STEP (owner decision required): design the guarded write path.")
    else:
        print("\nVERDICT A: no candidate window exposed the key blob.")
        print("  -> program RAM may not be service-readable at these forms; compare")
        print("     with the Dec-14 probe report (0x93e80000 saw the entry trampoline).")
    return verdict


def phase_b(which):
    if which == "before":
        cap = capture_window(STRUCT_START, STRUCT_END)
        if cap is None:
            print("[!] before-capture failed; nothing recorded")
            return
        STATE.write_text(json.dumps({"before": cap["dir"], "before_sha": cap["sha256"],
                                     "time": time.strftime("%F %T")}, indent=1))
        nz = sum(1 for i in range(0, len(cap["data"]), 1024)
                 if hashlib.sha256(cap["data"][i:i+1024]).hexdigest() != ZERO_SHA)
        print(f"\nbefore-capture saved: {cap['dir']}")
        print(f"  non-zero 1KiB blocks: {nz}/8")
        print("\nNOW, ON THE CAMERA (keep power on, do NOT pull battery):")
        print("  1. burst-shoot 20+ frames (or record 4K for ~30 s) — forces cache")
        print("     pressure and write-back of dirty menu-state lines")
        print("  2. keep the camera on and connected")
        print("  3. run:  python g95_sig_probe_session.py --phase-b after")
        return
    # after
    if not STATE.is_file():
        print("[!] no --phase-b before recorded in state; run 'before' first")
        return
    st = json.loads(STATE.read_text())
    before = Path(st["before"]) / "memory.bin"
    cap = capture_window(STRUCT_START, STRUCT_END)
    if cap is None:
        print("[!] after-capture failed")
        return
    b, a = before.read_bytes(), cap["data"]
    changed = [i for i in range(0, len(a), 1024) if b[i:i+1024] != a[i:i+1024]]
    nz_before = sum(1 for i in range(0, len(b), 1024)
                    if hashlib.sha256(b[i:i+1024]).hexdigest() != ZERO_SHA)
    nz_after = sum(1 for i in range(0, len(a), 1024)
                   if hashlib.sha256(a[i:i+1024]).hexdigest() != ZERO_SHA)
    verdict = {"phase": "B", "time": time.strftime("%F %T"),
               "before": st["before"], "after": cap["dir"],
               "blocks_changed": [hex(i) for i in changed],
               "nonzero_blocks_before": nz_before, "nonzero_blocks_after": nz_after}
    if nz_after > nz_before or changed:
        verdict["conclusion"] = ("(c) CACHE COHERENCY: struct region changed / became "
                                 "non-zero after cache pressure — live writes exist in "
                                 "RAM but were stale/zero in earlier reads")
    elif nz_before == 0:
        verdict["conclusion"] = ("(a) SERVICE FORCE-ENABLE / STRUCT UNUSED: still all-zero "
                                 "after cache pressure — the reader's zero view is stable")
    else:
        verdict["conclusion"] = "inconclusive — inspect block diffs manually"
    _save_verdict(verdict)
    print(f"\nafter-capture saved: {cap['dir']}")
    print(f"  non-zero blocks: before {nz_before}/8, after {nz_after}/8; "
          f"blocks changed: {[hex(i) for i in changed]}")
    print(f"VERDICT B: {verdict['conclusion']}")


def analyze():
    """Offline re-analysis of existing capture dirs (no USB)."""
    print("existing capture sessions (memory.bin present):")
    for d in sorted(CAPTURES.glob("*capture*")):
        rep = d / "report.json"
        mem = d / "memory.bin"
        if not rep.is_file():
            continue
        r = json.loads(rep.read_text())
        st = r.get("start", "")
        if st.lower() in (hex(STRUCT_START), "0x8a9c000") or mem.is_file():
            sha = ""
            if mem.is_file():
                data = mem.read_bytes()
                blocks = [data[i:i+1024] for i in range(0, len(data), 1024)]
                nz = sum(1 for b in blocks if hashlib.sha256(b).hexdigest() != ZERO_SHA)
                sha = f"  ({len(blocks)} blocks, {nz} non-zero)"
            print(f"  {d.name}: {st}-{r.get('end_exclusive','')} ok={r.get('ok')}{sha}")
    verdicts = sorted(CAPTURES.glob("sig-probe-verdict-*.json"))
    if verdicts:
        print("\nsaved verdicts:")
        for v in verdicts:
            print(f"  {v.name}")


def _save_verdict(verdict):
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = CAPTURES / f"sig-probe-verdict-{stamp}.json"
    out.write_text(json.dumps(verdict, indent=1) + "\n")
    print(f"verdict saved: {out}")


def plan():
    print(__doc__)
    print("Planned USB activity (read-only, 1 KiB block reads / 1 KiB-step captures):")
    for label, base in KEY_WINDOWS:
        print(f"  A: capture {base:#010x}-{base+0x400:#010x}  ({label} key/profile window)")
    for label, base in DATA_WINDOWS:
        print(f"  A: capture {base:#010x}-{base+0x800:#010x}  ({label} updater .data window)")
    print(f"  B: capture {STRUCT_START:#010x}-{STRUCT_END:#010x}  (menu-state BSS, x2)")
    print("\nPreconditions: camera connected, service interface 04DA:2370 bound to WinUSB,")
    print("battery sufficient. The tool stops at the first error; no retries, no writes.")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan", action="store_true")
    g.add_argument("--phase-a", action="store_true")
    g.add_argument("--phase-b", choices=("before", "after"))
    g.add_argument("--analyze", action="store_true")
    args = ap.parse_args()
    if args.plan:
        plan()
    elif args.phase_a:
        phase_a()
    elif args.phase_b:
        phase_b(args.phase_b)
    else:
        analyze()


if __name__ == "__main__":
    main()
