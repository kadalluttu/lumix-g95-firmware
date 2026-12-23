#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""g95_keyswap.py — GATE 1: RAM key swap (Panasonic <-> project ECDSA P-256 pubkey).

Swaps the 64-byte Panasonic G95 update-signature public key in RAM for the
project key, so the camera's updater accepts project-signed firmware packages.
This is the foothold entry point of the NOVA-port route. ALL camera I/O goes
through the proven guard pipeline in g95_usb_probe_windows.py (original-value
guard + ACK check + block readback + control re-read; single attempt, no retry).

KEY FACTS (hardware-verified / offline-verified):
  * Panasonic pubkey blob (64 B, LE x||y, on-curve P-256) lives in program.bin
    at file offset 0x7EB8F6 = link 0x0466B8F6 = runtime 0x9466B8F6. This script
    READS it from the firmware image at runtime (no key material hardcoded).
  * Profile struct link 0x0466B938: +0x54 len=0x40, +0x58 keyptr=0x0466B8F6.
    The updater dereferences keyptr -> reads the 64 B key -> ECDSA-verifies UPDs.
  * Project pubkey blob (64 B, LE x||y, on-curve) generated 2026-12-23:
      E:\\Hermes\\lumix-g95-research\\keys\\g95_project_pubkey.bin
    (the matching PRIVATE key signs project firmware — Gate 2/3 re-signer.)
  * Phase A (2026-12-23): key blob is LIVE-readable at all three address forms
    (0x04 / 0x84 / 0x94) — they alias the same physical RAM. Gate 0 (2026-12-23):
    0x9c writes are ACCEPTED (success ACK). This script performs the first
    DIFFERENT-value writes, which also verify address mapping via readback.

MODES:
  --status           READ-ONLY: read the live key blob, report stock/project/other.
  --verify-mapping   write a test pattern to dormant BSS 0x08A9C000, readback,
                     restore. Validates a 0x9c DIFFERENT-value write lands and
                     readback works (Gate 0 only proved same-value acceptance).
  --swap             write the project pubkey over the Panasonic key (32 guarded
                     halfword writes), then verify the full blob == project.
  --restore          write the Panasonic key back (32 guarded writes), verify.

SAFETY:
  * Every write carries --expect-original = the byte it expects to find, so a
    write is refused (no state change) if the target is not in the assumed state.
  * Read-only --status needs no --execute. Write modes require BOTH --execute and
    --yes — there is no silent write.
  * --swap ABORTS on the first halfword whose readback does not match, before
    touching the rest, so a wrong address form cannot leave a half-swapped key
    undetected. If it aborts mid-swap, run --restore to undo.
  * RAM-only: a power cycle reverts the key to stock (reloaded from flash).
    Persistence requires flashing a project-signed package (Gate 2/3).

ADDRESS FORM: default --addr-form runtime (0x9466B8F6), the form Phase A
confirmed for key reads. alias (0x8466B8F6) / flat (0x0466B8F6) alias the same
RAM. The first halfword's readback confirms the form lands before the rest go.
"""
from __future__ import annotations
import argparse, hashlib, os, re, subprocess, sys
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "g95_usb_probe_windows.py"

# Panasonic key is read from the firmware image at runtime (authoritative source;
# no key material hardcoded). program.bin file offset 0x7EB8F6.
PROGRAM_BIN = Path(os.environ.get(
    "LUMIX_G95_PROGRAM_BIN", r"E:\Hermes\lumix-g95-research\decoded\program.bin"))
PANASONIC_KEY_OFF = 0x7EB8F6

PROJECT_KEY_PATH = Path(r"E:\Hermes\lumix-g95-research\keys\g95_project_pubkey.bin")

LINK_KEY = 0x0466B8F6
FORMS = {"runtime": LINK_KEY + 0x90000000,   # 0x9466B8F6
         "alias":   LINK_KEY + 0x80000000,   # 0x8466B8F6
         "flat":    LINK_KEY}                # 0x0466B8F6
BSS_TARGET = 0x08A9C000          # dormant postboot5 BSS, reads all-zero
BSS_TEST_VALUE = "a55a"          # non-zero pattern for the different-value test


def panasonic_key() -> bytes:
    if not PROGRAM_BIN.exists():
        sys.exit(f"program.bin missing: {PROGRAM_BIN} (set LUMIX_G95_PROGRAM_BIN)")
    data = PROGRAM_BIN.read_bytes()
    blob = data[PANASONIC_KEY_OFF:PANASONIC_KEY_OFF + 64]
    if len(blob) != 64:
        sys.exit("program.bin too small for the key blob at 0x7EB8F6")
    return blob


def project_key() -> bytes:
    if not PROJECT_KEY_PATH.exists():
        sys.exit(f"project pubkey missing: {PROJECT_KEY_PATH} (regenerate it)")
    blob = PROJECT_KEY_PATH.read_bytes()
    if len(blob) != 64:
        sys.exit(f"project pubkey must be 64 bytes, got {len(blob)}")
    return blob


def run_tool(args, timeout=180):
    cmd = [sys.executable, str(TOOL)] + args
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def read_key_blob(key_addr: int):
    """Read the live 64-byte key blob via --capture. Returns (blob|None, out)."""
    base = key_addr & ~0x3FF
    off = key_addr - base
    rc, out = run_tool(["--capture", hex(base), hex(base + 0x400)])
    m = re.search(r"session:\s*(.+?)[\\/]session\.zip", out)
    if not m:
        return None, out
    mem = Path(m.group(1).strip()) / "memory.bin"
    if not mem.exists():
        return None, out
    block = mem.read_bytes()
    if len(block) < off + 64:
        return None, out
    return block[off:off + 64], out


def classify(blob):
    if blob is None:
        return "UNREADABLE"
    sha = hashlib.sha256(blob).hexdigest()
    if sha == hashlib.sha256(panasonic_key()).hexdigest():
        return "PANASONIC (stock)"
    if sha == hashlib.sha256(project_key()).hexdigest():
        return "PROJECT (swapped)"
    return f"UNKNOWN/OTHER sha {sha[:16]}…"


def guarded_write(addr: int, data2: bytes, expect2: bytes):
    """One halfword write through the tool's guard pipeline. Returns (ok, out)."""
    rc, out = run_tool(["--write", hex(addr), "--write-data", data2.hex(),
                        "--expect-original", expect2.hex()])
    ok = rc == 0 and ("readback OK" in out or '"ok": true' in out)
    return ok, out


def cmd_status(key_addr):
    blob, out = read_key_blob(key_addr)
    print(f"live key blob @ {key_addr:#010x}: {classify(blob)}")
    if blob:
        print(f"  sha256 {hashlib.sha256(blob).hexdigest()}")
    else:
        print("  (could not read blob — is the camera in service mode + connected?)")
    return 0


def cmd_verify_mapping():
    print(f"[verify-mapping] different-value write test on dormant BSS {BSS_TARGET:#x}")
    rc, out = run_tool(["--probe", hex(BSS_TARGET)])
    zeros = "5f70bf18" in out
    print("  pre-read:", "all-zero (good)" if zeros else "NON-ZERO (investigate!)")
    if not zeros:
        print("  ABORT: BSS target is not all-zero; pick a known-dormant target.")
        return 2
    ok, out = guarded_write(BSS_TARGET, bytes.fromhex(BSS_TEST_VALUE), b"\x00\x00")
    print("  wrote", BSS_TEST_VALUE, "->", "OK (landed)" if ok else "FAILED")
    if not ok:
        print("  ABORT: test write did not land; mechanism/mapping unconfirmed.")
        return 2
    ok2, out2 = guarded_write(BSS_TARGET, b"\x00\x00", bytes.fromhex(BSS_TEST_VALUE))
    print("  restored 0000 ->", "OK" if ok2 else "FAILED")
    print("  RESULT:", "write mechanism + address mapping CONFIRMED "
                       "(different-value lands, readback works, restore works)"
          if ok2 else "restore failed — INVESTIGATE, BSS may hold the test pattern")
    return 0 if ok2 else 2


def cmd_swap(key_addr, execute):
    pan = panasonic_key()
    proj = project_key()
    blob, _ = read_key_blob(key_addr)
    state = classify(blob)
    print(f"[swap] current key state: {state}")
    if state != "PANASONIC (stock)":
        print("  ABORT: live key is not the stock Panasonic key; --swap expects stock.")
        print("  (If already swapped use --restore; if UNKNOWN, investigate.)")
        return 2
    if not execute:
        print("  DRY PLAN (no --execute): would write 32 halfwords, e.g.:")
        for i in range(0, 8, 2):
            print(f"    {key_addr + i:#010x}: {pan[i:i+2].hex()} -> {proj[i:i+2].hex()}")
        print("    … (32 total) …")
        print("  re-run with --execute --yes to perform the swap.")
        return 0
    print(f"  performing swap (32 guarded writes to {key_addr:#010x}) ...")
    for i in range(0, 64, 2):
        ok, out = guarded_write(key_addr + i, proj[i:i+2], pan[i:i+2])
        if not ok:
            print(f"  ABORT at offset {i:#04x}: guard/readback failed. Key may be partially")
            print("  swapped — run --restore to revert. Last output:")
            print(out[-800:])
            return 2
        print(f"    [{i//2+1:2d}/32] {key_addr+i:#010x} {pan[i:i+2].hex()}->{proj[i:i+2].hex()} OK")
    blob2, _ = read_key_blob(key_addr)
    state2 = classify(blob2)
    print(f"  post-swap state: {state2}")
    if state2 == "PROJECT (swapped)":
        print("  SWAP COMPLETE — updater will now verify project-signed packages.")
        print("  NOTE: RAM-only; a power cycle reverts to stock. Persistence = Gate 2/3 flash.")
        return 0
    print("  WARNING: post-swap blob is not the project key — INVESTIGATE / --restore.")
    return 2


def cmd_restore(key_addr, execute):
    pan = panasonic_key()
    blob, _ = read_key_blob(key_addr)
    state = classify(blob)
    print(f"[restore] current key state: {state}")
    if state == "PANASONIC (stock)":
        print("  already stock — nothing to do.")
        return 0
    if not execute:
        print("  DRY PLAN (no --execute): would write the stock Panasonic key back.")
        return 0
    src = blob if blob else pan
    print("  restoring stock key (guarded writes) ...")
    for i in range(0, 64, 2):
        cur = src[i:i+2]
        if cur == pan[i:i+2]:
            continue  # already correct
        ok, out = guarded_write(key_addr + i, pan[i:i+2], cur)
        if not ok:
            print(f"  ABORT at offset {i:#04x}. Last output:\n{out[-800:]}")
            return 2
        print(f"    [{i//2+1:2d}/32] {key_addr+i:#010x} {cur.hex()}->{pan[i:i+2].hex()} OK")
    blob2, _ = read_key_blob(key_addr)
    state2 = classify(blob2)
    print(f"  post-restore state: {state2}")
    return 0 if state2 == "PANASONIC (stock)" else 2


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--status", action="store_true", help="read-only: report live key state")
    ap.add_argument("--verify-mapping", action="store_true", help="BSS different-value write test")
    ap.add_argument("--swap", action="store_true", help="write project pubkey over Panasonic key")
    ap.add_argument("--restore", action="store_true", help="write Panasonic key back")
    ap.add_argument("--addr-form", choices=("runtime", "alias", "flat"), default="runtime")
    ap.add_argument("--execute", action="store_true", help="perform real writes (with --yes)")
    ap.add_argument("--yes", action="store_true", help="authorized non-interactive write")
    args = ap.parse_args()

    modes = [args.status, args.verify_mapping, args.swap, args.restore]
    if sum(modes) != 1:
        ap.error("choose exactly one of --status / --verify-mapping / --swap / --restore")
    if (args.execute and not args.yes) and (args.swap or args.restore or args.verify_mapping):
        ap.error("--execute also requires --yes for write modes")

    key_addr = FORMS[args.addr_form]
    print(f"key address ({args.addr_form} form): {key_addr:#010x}")

    if args.status:
        return cmd_status(key_addr)
    if args.verify_mapping:
        if not (args.execute and args.yes):
            ap.error("--verify-mapping performs writes; require --execute --yes")
        return cmd_verify_mapping()
    if args.swap:
        return cmd_swap(key_addr, args.execute and args.yes)
    if args.restore:
        return cmd_restore(key_addr, args.execute and args.yes)


if __name__ == "__main__":
    sys.exit(main())
