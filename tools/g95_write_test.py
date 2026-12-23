#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""g95_write_test.py — Gate 0: prove the G95 accepts 0x9c RAM writes, minimally.

This is the FIRST gate of the NOVA-foothold route. It performs a SAME-VALUE
write (writes the current value back -> zero state change) to a dormant BSS
target, through the EXISTING proven guard pipeline in g95_usb_probe_windows.py.
It does NOT reimplement the write; it orchestrates the tool's guarded --write
in the safe order: read-only probe -> dry-run (guard validation, nothing sent)
-> explicit confirmation -> real same-value write -> readback verdict.

TARGET (default): 0x08A9C000 — postboot5 menu-state BSS. Reads all-zero and is
proven DORMANT in service mode (Thread-1 closed 2026-12-23). Writing 0x0000
over 0x0000 is a value no-op.

HONEST RISK (read before --execute):
  * This is MINIMUM-risk, not zero-risk. It IS a write.
  * Residual uncertainty: whether 0x9c write-address semantics exactly match
    0x5c read-address semantics (the GX9-proven write used the 0x80000000+
    alias form). The guard read + same-value + readback + abort-on-anomaly
    contain obvious failure, but a write is a write.
  * Owner must be present; camera in service mode; battery sufficient.
  * NO retry. Any mismatch -> the tool aborts and reports; nothing is forced.

Usage:
    python g95_write_test.py                      # read-only + dry-run only (safe)
    python g95_write_test.py --execute            # after typing the confirm word
    python g95_write_test.py --target 0x08A9C000 --value 0000
"""
from __future__ import annotations
import argparse, json, re, subprocess, sys
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "g95_usb_probe_windows.py"
CONFIRM_WORD = "***"

def run(args, timeout=180):
    cmd = [sys.executable, str(TOOL)] + args
    print(f"$ {' '.join(args)}", flush=True)
    # stdin=DEVNULL: child tools must never consume the parent's stdin, or they
    # drain the piped confirm word before input() reads it (caused a false abort).
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL)
    out = (p.stdout or "") + (p.stderr or "")
    print(out, flush=True)
    return p.returncode, out

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", type=lambda s: int(s, 0), default=0x08A9C000,
                    help="even (halfword-aligned) RAM address to same-value-write")
    ap.add_argument("--value", default="0000", help="2-byte hex value to write (= expected original)")
    ap.add_argument("--execute", action="store_true",
                    help="actually send the write (requires --yes or typed confirm word)")
    ap.add_argument("--yes", action="store_true",
                    help="skip the interactive confirm prompt (authorized non-interactive run; "
                         "the tool's --expect-original guard is the real safety net)")
    args = ap.parse_args()

    if args.target % 2:
        sys.exit("target must be halfword-aligned (even)")
    if len(bytes.fromhex(args.value)) != 2:
        sys.exit("--value must be exactly 2 bytes (4 hex chars)")

    print("=" * 68)
    print(f"GATE 0 — same-value 0x9c write test")
    print(f"  target : {args.target:#010x}  (dormant BSS, expect all-zero)")
    print(f"  value  : {args.value}  (written over itself => zero state change)")
    print("=" * 68)

    # Step 1: read-only probe (confirm target readable; shows block sha + head)
    print("\n[1/4] READ-ONLY probe of the target block ...")
    rc, out = run(["--probe", hex(args.target)])
    if rc != 0:
        sys.exit("probe failed — camera not reachable / not in service mode. STOP.")

    # Step 2: dry-run (validates the guard pipeline; sends NOTHING)
    print("\n[2/4] DRY-RUN (guard validation; no write sent) ...")
    rc, out = run(["--write", hex(args.target), "--write-data", args.value,
                   "--expect-original", args.value, "--write-dry-run"])
    if rc != 0 or "dry run" not in out.lower():
        print("\nDRY-RUN did not validate cleanly — STOP. Do not --execute.")
        print("Likely cause: the target block does not currently read as the expected")
        print("value, so the original-value guard would reject the write. Pick a target")
        print("that reads as --value, or re-read the block first.")
        sys.exit(2)
    print("  dry-run OK: guard pipeline validated, nothing written.")

    if not args.execute:
        print("\n[3/4] SKIPPED (no --execute). This was read-only + dry-run only.")
        print("To perform the real same-value write, re-run with --execute and")
        print(f"type the confirm word: {CONFIRM_WORD}")
        return

    # Step 3: explicit confirmation (skipped with --yes for authorized non-interactive runs)
    print(f"\n[3/4] REAL WRITE confirmation.")
    print(f"  You are about to send a 0x9c write to {args.target:#010x}.")
    if args.yes:
        print("  --yes given: proceeding (authorized run; tool guard is the safety net).")
    else:
        print(f"  Owner present? camera in service mode? battery OK? (y/N)")
        try:
            ans = input("  type the confirm word to proceed: ").strip()
        except EOFError:
            ans = ""
        if ans != CONFIRM_WORD:
            print("  confirmation failed — no write sent. (abort)")
            sys.exit(3)

    # Step 4: real same-value write (tool does guard/ACK/readback/diff/control-check)
    print("\n[4/4] REAL same-value write (guarded, no retry) ...")
    rc, out = run(["--write", hex(args.target), "--write-data", args.value,
                   "--expect-original", args.value])
    ok = rc == 0 and ("readback OK" in out or '"ok": true' in out)
    print("\n" + "=" * 68)
    if ok:
        print("GATE 0 RESULT: 0x9c write ACCEPTED and verified on G95.")
        print("  => the write primitive works; key-swap foothold is unblocked.")
        print("  Next: Gate 1 (key-swap infra) — but only with owner sign-off,")
        print("  because the next write changes a REAL value (the signature key).")
    else:
        print("GATE 0 RESULT: write NOT confirmed (see tool output above).")
        print("  => 0x9c may be unproven/rejected on G95, or address-form mismatch.")
        print("  DO NOT proceed to key-swap. Re-read the target; investigate the")
        print("  ACK/error frame in the session log before any further writes.")
    print("=" * 68)

if __name__ == "__main__":
    main()
