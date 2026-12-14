#!/usr/bin/env python3
"""Test known community-recovered Lumix firmware keys against the
G95's encrypted components (a key is confirmed when the decoded plaintext
matches the SHA-256 stored in the UPD component directory).

Known keys are per-model, so this is the fastest negative/positive test when
investigating a new body. Status (2026-11-29): neither works on the G95 —
the G95 needs its own key, recoverable via the GX9 service-USB method
(see docs/key-recovery.md).

Usage:
    python3 try_keys.py G95__V12.bin                    # known community keys
    python3 try_keys.py G95__V12.bin --key 00112233...  # test a candidate
                                                       # (from tools/scan_key.py)
"""
import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from analyze_g95 import decode, parse

# Community-recovered keys, all published in MIT-licensed repos:
KEYS = {
    "G9 v2.7 (MC471)": "e30b70e1bdc61dacc7057545d85d0b1d",   # flwrgirl/lumix-g9-firmware
    "GM1/GM5": "350481b566d22d5b89dc46775e644622",            # flickering-star test vector
    "G95 v1.2": "b84c0a94e1938584aa529796fdb3e5ad",          # recovered in this repo, 2026-12-13
}


def main():
    ap = argparse.ArgumentParser(description="G95 known-key test")
    ap.add_argument("image")
    ap.add_argument("--key", action="append", default=[], metavar="HEX",
                    help="additional 16-byte key to test, hex (repeatable)")
    args = ap.parse_args()

    keys = dict(KEYS)
    for i, keyhex in enumerate(args.key):
        if len(keyhex) != 32 or not all(c in "0123456789abcdefABCDEF" for c in keyhex):
            ap.error(f"--key must be 32 hex chars (16 bytes): {keyhex!r}")
        keys[f"candidate #{i + 1}"] = keyhex

    IMAGE = open(args.image, "rb").read()
    comps = parse(IMAGE)

    # sanity: clear components must match the directory SHA-256
    bad = [c["name"] for c in comps
           if c["flags"] == 2 and c["size"] and
           hashlib.sha256(IMAGE[c["offset"]:c["offset"] + c["size"]]).digest() != c["sha"]]
    if bad:
        print(f"parsing sanity FAILED for {bad} — do not trust this image layout")
        return 1
    print("parsing sanity: clear components all match directory SHA-256")

    small = min((c for c in comps if c["flags"] == 3 and c["size"]),
                key=lambda c: c["size"])
    print(f"test component: {small['name']} ({small['size']} bytes)")
    raw = IMAGE[small["offset"]:small["offset"] + small["size"]]

    winner = None
    for label, keyhex in keys.items():
        plain = decode(raw, small["iv"], bytes.fromhex(keyhex))
        ok = hashlib.sha256(plain).digest() == small["sha"]
        print(f"  {label}: {'*** KEY WORKS ***' if ok else 'no'}")
        if ok:
            winner = (label, keyhex)
            break

    if winner:
        print(f"\ndecoding all encrypted components with {winner[0]}:")
        ok_all = True
        for c in comps:
            if c["flags"] == 3 and c["size"]:
                data = IMAGE[c["offset"]:c["offset"] + c["size"]]
                p = decode(data, c["iv"], bytes.fromhex(winner[1]))
                ok = hashlib.sha256(p).digest() == c["sha"]
                ok_all = ok_all and ok
                print(f"  {c['name']:<14} {'OK' if ok else 'FAIL'}")
        print("ALL COMPONENTS DECODED" if ok_all else "PARTIAL DECODE")
    else:
        print("\nno known key works — the G95 has its own per-model key.")
        print("recovery path: docs/key-recovery.md (service-USB capture + key scan)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
