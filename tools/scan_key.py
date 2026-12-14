#!/usr/bin/env python3
"""Scan a service-USB capture (or any binary) for the G95's 16-byte AES key.

Recovery step 4 of docs/key-recovery.md: the release key lives in the main
program image, so every 16-byte window of a `program` capture is a candidate.
A candidate is confirmed when it decrypts the smallest encrypted component
(eep_act_a, 2048 B) to its directory plaintext SHA-256, then re-confirmed
against dtb / zimage / rootfs1.

The single-key 5-round AES in analyze_g95.py is the verified reference; this
tool adds a batched implementation (thousands of candidate keys per pass) and
cross-checks it against the reference in --selftest, so the scan can be
trusted before any capture exists.

Usage:
    python3 tools/scan_key.py G95__V12.bin --selftest
    python3 tools/scan_key.py G95__V12.bin capture.bin
    python3 tools/scan_key.py G95__V12.bin capture.bin --start 0x8d0000 --end 0x8e0000
    python3 tools/scan_key.py G95__V12.bin capture.bin --component zimage
"""
import argparse
import hashlib
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent))
from analyze_g95 import INV, MUL, SHIFT, SBOX, decode, multiply, parse

ROUNDS = 5
SCHEDULE_BYTES = 16 * (ROUNDS + 1)  # 96
CONFIRM_NAMES = ("dtb", "zimage", "rootfs1")


# --- batched 5-round AES-128 (cross-checked against analyze_g95.decode) ---
def schedule_many(keys):
    """Key expansion for a batch of keys: (N,16) -> (N,96)."""
    out = np.zeros((keys.shape[0], SCHEDULE_BYTES), dtype=np.uint8)
    out[:, :16] = keys
    rc = 1
    for w in range(4, SCHEDULE_BYTES // 4):
        temp = out[:, (w - 1) * 4:w * 4].copy()
        if w % 4 == 0:
            temp = SBOX[np.roll(temp, -1, axis=1)]
            temp[:, 0] ^= rc
            rc = multiply(rc, 2)
        out[:, w * 4:(w + 1) * 4] = out[:, (w - 4) * 4:(w - 3) * 4] ^ temp
    return out


def decrypt_ecb_many(blocks, keys):
    """5-round AES-128 ECB decrypt: blocks (B,16), keys (N,16) -> (N,B,16)."""
    n = keys.shape[0]
    rk = schedule_many(keys)
    state = blocks[None, :, :] ^ rk[:, None, 16 * ROUNDS:16 * (ROUNDS + 1)]
    for r in range(ROUNDS - 1, -1, -1):
        temp = INV[state[:, :, SHIFT]] ^ rk[:, None, 16 * r:16 * (r + 1)]
        if r == 0:
            state = temp
        else:
            cols = temp.reshape(n, -1, 4, 4)
            state = (MUL[14][cols] ^ MUL[11][np.roll(cols, -1, axis=3)]
                     ^ MUL[13][np.roll(cols, -2, axis=3)]
                     ^ MUL[9][np.roll(cols, -3, axis=3)]).reshape(n, -1, 16)
    return state


def cbc_decrypt_many(ct, iv, keys):
    """5-round AES-128-CBC decrypt of one ciphertext under N keys -> (N,B,16)."""
    blocks = np.frombuffer(ct, dtype=np.uint8).reshape(-1, 16)
    prev = np.concatenate([np.broadcast_to(np.frombuffer(iv, dtype=np.uint8), (1, 16)),
                           blocks[:-1]])
    return decrypt_ecb_many(blocks, keys) ^ prev[None, :, :]


# --- scan ---
def scan(blob, ct, iv, target, start=0, end=None, chunk=4096, progress=True):
    """Yield (offset, key) for every 16-byte window that decodes ct to target."""
    windows = np.lib.stride_tricks.sliding_window_view(
        np.frombuffer(blob, dtype=np.uint8), 16)
    total = windows.shape[0]
    lo, hi = max(0, start), min(total, total if end is None else end)
    t0 = last = time.time()
    for base in range(lo, hi, chunk):
        stop = min(base + chunk, hi)
        keys = np.ascontiguousarray(windows[base:stop])
        plains = cbc_decrypt_many(ct, iv, keys)
        for j in range(stop - base):
            if hashlib.sha256(plains[j].tobytes()).digest() == target:
                off = base + j
                yield off, bytes(blob[off:off + 16])
        now = time.time()
        if progress and now - last >= 10:
            done, span = stop - lo, hi - lo
            rate = done / max(now - t0, 1e-9)
            print(f"  {done:,}/{span:,} windows ({done / span:.0%})"
                  f"  {rate:,.0f} win/s  ETA {(hi - stop) / max(rate, 1e-9) / 60:.1f} min",
                  flush=True)
            last = now


def confirm_key(image, comps, key):
    """Re-verify a candidate on the larger components. Returns [(name, ok)]."""
    out = []
    for name in CONFIRM_NAMES:
        c = next((c for c in comps if c["name"] == name), None)
        if c is None:
            continue
        plain = decode(image[c["offset"]:c["offset"] + c["size"]], c["iv"], key)
        out.append((name, hashlib.sha256(plain).digest() == c["sha"]))
    return out


def selftest(image):
    """Offline verification: batched AES == verified AES, synthetic key found,
    no false positive, confirmation path exercised. No capture needed."""
    comps = parse(image)
    enc = [c for c in comps if c["flags"] == 3 and c["size"]]
    small = min(enc, key=lambda c: c["size"])
    ct = image[small["offset"]:small["offset"] + small["size"]]
    iv, sha = small["iv"], small["sha"]
    rng = np.random.default_rng(20261129)

    # 1) batched implementation must reproduce the verified single-key path
    keys = rng.integers(0, 256, (64, 16), dtype=np.uint8)
    batched = cbc_decrypt_many(ct, iv, keys)
    for j in range(keys.shape[0]):
        ref = decode(ct, iv, bytes(keys[j]))
        assert batched[j].tobytes() == ref, f"batched decrypt mismatch, key {j}"
    print(f"batched 5-round AES == verified single-key path "
          f"(64 keys x {small['size']} B on {small['name']})")

    # 2) synthetic key-in-haystack; the oracle is built with the VERIFIED path
    key = bytes(rng.integers(0, 256, 16, dtype=np.uint8))
    ct2 = bytes(rng.integers(0, 256, small["size"], dtype=np.uint8))
    iv2 = bytes(rng.integers(0, 256, 16, dtype=np.uint8))
    target = hashlib.sha256(decode(ct2, iv2, key)).digest()
    pad = 1 << 16
    noise = bytes(rng.integers(0, 256, 2 * pad + 16, dtype=np.uint8))
    haystack = noise[:pad] + key + noise[pad + 16:]
    hits = list(scan(haystack, ct2, iv2, target, chunk=2048, progress=False))
    assert len(hits) == 1 and hits[0] == (pad, key), hits
    print(f"synthetic scan: key recovered at offset {pad} (1 hit)")

    # 3) negative control: the haystack must not decode the real component
    assert not list(scan(haystack, ct, iv, sha, chunk=2048, progress=False))
    print("negative control: no false positive on the real component")

    # 4) confirmation path smoke test (random key: every check must fail)
    results = confirm_key(image, comps, key)
    assert results and not any(ok for _, ok in results), results
    print(f"confirmation path exercised on {len(results)} components (all FAIL, as expected)")
    print("SELFTEST OK")


def main():
    ap = argparse.ArgumentParser(description="G95 AES key scanner (recovery step 4)")
    ap.add_argument("image", help="G95__V12.bin (provides the SHA-256 targets)")
    ap.add_argument("capture", nargs="?", help="binary to scan (e.g. a program capture)")
    ap.add_argument("--selftest", action="store_true",
                    help="offline verification; no capture needed")
    ap.add_argument("--component", default=None, metavar="NAME",
                    help="test component (default: smallest encrypted, eep_act_a)")
    ap.add_argument("--start", type=lambda s: int(s, 0), default=0,
                    help="scan start offset (default 0; accepts 0x...)")
    ap.add_argument("--end", type=lambda s: int(s, 0), default=None,
                    help="scan end offset (default: end of capture)")
    ap.add_argument("--chunk", type=int, default=4096,
                    help="candidate keys per batch (default 4096)")
    args = ap.parse_args()

    image = open(args.image, "rb").read()
    comps = parse(image)
    enc = [c for c in comps if c["flags"] == 3 and c["size"]]
    if args.component:
        comp = next((c for c in enc if c["name"] == args.component), None)
        if comp is None:
            ap.error(f"no encrypted component named {args.component!r}; "
                     f"choose from: {', '.join(c['name'] for c in enc)}")
    else:
        comp = min(enc, key=lambda c: c["size"])

    if args.selftest:
        return selftest(image)

    if not args.capture:
        ap.error("a capture to scan is required (or --selftest)")
    blob = open(args.capture, "rb").read()
    ct = image[comp["offset"]:comp["offset"] + comp["size"]]

    n_windows = max(0, len(blob) - 15)
    print(f"capture: {args.capture} ({len(blob):,} B, {n_windows:,} windows)")
    print(f"test component: {comp['name']} ({comp['size']:,} B, "
          f"plaintext sha256 {comp['sha'].hex()[:16]}...)")
    print(f"range: [{args.start:#x}, {len(blob) if args.end is None else args.end:#x})  "
          f"batch {args.chunk}")

    hits = []
    for off, key in scan(blob, ct, comp["iv"], comp["sha"],
                         start=args.start, end=args.end, chunk=args.chunk):
        hits.append((off, key))
        print(f"\n*** KEY CANDIDATE at capture offset {off:#x}: {key.hex()} ***")
        for name, ok in confirm_key(image, comps, key):
            print(f"  confirm {name:<8} {'OK' if ok else 'FAIL'}")
        print(f"  verify everywhere: python3 tools/try_keys.py {args.image} --key {key.hex()}")

    if not hits:
        print("\nno key found in range — extend the range, or re-check the capture")
        return 1
    confirmed = [k for _, k in hits
                 if all(ok for _, ok in confirm_key(image, comps, k))]
    if confirmed:
        print(f"\nG95 KEY (confirmed on {', '.join(CONFIRM_NAMES)}): {confirmed[0].hex()}")
    else:
        print("\nunconfirmed candidate(s) — treat with suspicion")
    return 0


if __name__ == "__main__":
    sys.exit(main())
