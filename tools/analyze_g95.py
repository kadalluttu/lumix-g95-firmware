#!/usr/bin/env python3
"""Lumix G90/G91/G95 (DC-G90/G91/G95) UPD firmware container analyzer.

Parses the official update image per the UPD format documented by the
MIT-licensed community research (github.com/flwrgirl/lumix-g9-firmware,
github.com/flickering-star/lumix-firmware-research): container header,
component directory (0x5C records), per-component plaintext SHA-256 and
CBC IVs. Verifies the outer CRC32. The 5-round AES-128 implementation
(truncated key schedule — standard ten-round AES does NOT decrypt Lumix
components) is adapted from flwrgirl/lumix-g9-firmware (MIT).

Usage:
    python3 analyze_g95.py G95__V12.bin
"""
import argparse
import hashlib
import struct
import zlib

import numpy as np

# --- 5-round AES-128 (SPDX-License-Identifier: MIT, from flwrgirl/lumix-g9-firmware) ---
def multiply(a, b):
    value = 0
    for _ in range(8):
        if b & 1:
            value ^= a
        a = ((a << 1) ^ (0x11b if a & 128 else 0)) & 255
        b >>= 1
    return value


def rotate(a, n):
    return ((a << n) | (a >> (8 - n))) & 255


def sbox_entry(a):
    inv = 1 if a else 0
    for _ in range(254):
        inv = multiply(inv, a)
    return inv ^ rotate(inv, 1) ^ rotate(inv, 2) ^ rotate(inv, 3) ^ rotate(inv, 4) ^ 0x63


SBOX = np.array([sbox_entry(a) for a in range(256)], dtype=np.uint8)
INV = np.argsort(SBOX).astype(np.uint8)
MUL = {n: np.array([multiply(a, n) for a in range(256)], dtype=np.uint8) for n in (9, 11, 13, 14)}
SHIFT = np.array([(i + 16 - 4 * (i % 4)) % 16 for i in range(16)])


def schedule(key, rounds):
    out = np.zeros(16 * (rounds + 1), dtype=np.uint8)
    out[:16] = np.frombuffer(key, dtype=np.uint8)
    rc = 1
    for p in range(16, len(out), 4):
        temp = out[p - 4:p].copy()
        if p % 16 == 0:
            temp = SBOX[np.roll(temp, -1)]
            temp[0] ^= rc
            rc = multiply(rc, 2)
        out[p:p + 4] = out[p - 16:p - 12] ^ temp
    return out


def decrypt_ecb(data, key, rounds):
    blocks = np.frombuffer(data, dtype=np.uint8).reshape(-1, 16)
    rk = schedule(key, rounds)
    state = blocks ^ rk[16 * rounds:16 * (rounds + 1)]
    for r in range(rounds - 1, -1, -1):
        temp = INV[state[:, SHIFT]] ^ rk[16 * r:16 * (r + 1)]
        if r == 0:
            state = temp
        else:
            cols = temp.reshape(-1, 4, 4)
            state = (MUL[14][cols] ^ MUL[11][np.roll(cols, -1, axis=2)]
                     ^ MUL[13][np.roll(cols, -2, axis=2)]
                     ^ MUL[9][np.roll(cols, -3, axis=2)]).reshape(-1, 16)
    return state


def decode(data, iv, key):
    """5-round AES-128-CBC decrypt of one component."""
    blocks = np.frombuffer(data, dtype=np.uint8).reshape(-1, 16)
    plain = decrypt_ecb(data, key, 5)
    plain ^= np.vstack((np.frombuffer(iv, dtype=np.uint8), blocks[:-1]))
    return plain.tobytes()


# --- UPD container ---
def parse(IMAGE):
    count = struct.unpack_from("<I", IMAGE, 0x2E8)[0]
    components = []
    for i in range(count):
        entry = 0x2EC + i * 0x5C
        name = IMAGE[entry:entry + 12].rstrip(b"\x00").decode("ascii", "replace")
        relative, size, destination, flags = struct.unpack_from("<IIII", IMAGE, entry + 12)
        components.append(dict(
            i=i, name=name, offset=relative + 0x200, size=size,
            destination=destination, flags=flags,
            sha=IMAGE[entry + 28:entry + 60],      # plaintext SHA-256
            iv=IMAGE[entry + 60:entry + 76]))      # AES-CBC IV
    return components


def main():
    ap = argparse.ArgumentParser(description="Lumix G95 UPD container analyzer")
    ap.add_argument("image", help="G95__V12.bin / G90__V12.bin (identical)")
    args = ap.parse_args()

    IMAGE = open(args.image, "rb").read()
    print(f"image: {len(IMAGE)} bytes  SHA-256 {hashlib.sha256(IMAGE).hexdigest()}")

    checks = [
        ("magic UPD\\0", IMAGE[:4] == b"UPD\x00"),
        ("inner marker 'panasonic'", IMAGE[0x200:0x209] == b"panasonic"),
        ("outer CRC32", struct.unpack_from("<I", IMAGE, 0x40)[0]
         == (zlib.crc32(IMAGE[0x200:]) & 0xFFFFFFFF)),
    ]
    for label, ok in checks:
        print(f"  {label}: {'OK' if ok else 'FAIL'}")

    comps = parse(IMAGE)
    print(f"components: {len(comps)}  (sig @0x220, directory @0x2EC, "
          f"payloads from 0x{comps[0]['offset']:x})")
    print(f"{'#':>3} {'name':<14} {'size':>10} {'flags':>5}  "
          f"{'sha256(plaintext)':<18}  IV")
    for c in comps:
        print(f"{c['i']:>3} {c['name']:<14} {c['size']:>10} {c['flags']:>5}  "
              f"{c['sha'].hex()[:16]}...  {c['iv'].hex()[:16]}...")

    enc = [c for c in comps if c["flags"] == 3 and c["size"]]
    clear = [c for c in comps if c["flags"] == 2 and c["size"]]
    print(f"\nencrypted: {len(enc)}  clear: {len(clear)}")

    for c in clear:
        raw = IMAGE[c["offset"]:c["offset"] + c["size"]]
        ok = hashlib.sha256(raw).digest() == c["sha"]
        print(f"  clear {c['name']:<14} {'SHA OK' if ok else 'SHA FAIL'}")


if __name__ == "__main__":
    main()
