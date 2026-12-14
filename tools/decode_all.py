#!/usr/bin/env python3
"""Decode every G95 firmware component to decoded/ and verify all hashes.

Writes each component (29 decrypted + the clear ones) to decoded/<name>.bin
and a decoded/manifest.json with sizes, SHA-256s and directory metadata.
Every output must match the UPD directory's plaintext SHA-256 — a single
mismatch aborts. The decoded/ tree is gitignored (vendor firmware images).

Usage:
    python3 tools/decode_all.py G95__V12.bin [--out decoded]
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from analyze_g95 import decode, parse


def main():
    ap = argparse.ArgumentParser(description="Decode all G95 components")
    ap.add_argument("image", help="G95__V12.bin")
    ap.add_argument("--out", default="decoded", help="output directory")
    args = ap.parse_args()

    image = open(args.image, "rb").read()
    comps = parse(image)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    key = None
    from try_keys import KEYS
    for label, keyhex in KEYS.items():
        if label.startswith("G95"):
            key = bytes.fromhex(keyhex)
    if key is None:
        ap.error("no G95 key in try_keys.KEYS — recovery missing?")

    manifest, bad = [], []
    for c in comps:
        if not c["size"]:
            continue
        raw = image[c["offset"]:c["offset"] + c["size"]]
        data = decode(raw, c["iv"], key) if c["flags"] == 3 else raw
        ok = hashlib.sha256(data).digest() == c["sha"]
        (out / f"{c['name']}.bin").write_bytes(data)
        manifest.append(dict(name=c["name"], flags=c["flags"], size=c["size"],
                             sha256=c["sha"].hex(), verified=ok,
                             destination=c["destination"]))
        print(f"  {c['name']:<14} {c['size']:>10,} B  {'OK' if ok else 'FAIL'}")
        if not ok:
            bad.append(c["name"])

    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    if bad:
        print(f"VERIFICATION FAILED for {bad} — do not use these outputs")
        return 1
    total = sum(m["size"] for m in manifest)
    print(f"\n{len(manifest)} components, {total:,} bytes, all verified -> {out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
