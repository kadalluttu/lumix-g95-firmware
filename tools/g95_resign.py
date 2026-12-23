#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""g95_resign.py — GATE 2/3: UPD re-signer (sign project firmware with the project key).

Re-signs a G95 UPD container's signed directory with the PROJECT ECDSA P-256 key,
so a camera whose RAM key has been swapped (Gate 1) accepts the result. The
signature scheme is hardware-confirmed against the stock G95__V12.bin:

  * Message      = UPD[0x2A0 : 0x2EC + count*0x5C]   (repeated header + directory)
  * count        = LE32 @ 0x2E8  (38 for the stock image)
  * Digest       = SHA-256(message), used as a LITTLE-ENDIAN integer
  * Signature    = UPD[0x220:0x260], r||s each LITTLE-ENDIAN (64 bytes)
  * Public key   = 64-byte LE x||y (on-curve P-256)
  * Outer CRC32  = LE32 @ 0x040 over [0x200, EOF)  — recomputed after any edit

The stock signature VERIFIES with the Panasonic key (program.bin file 0x7EB8F6),
and a project re-signature VERIFIES with the project key — both proven offline
(see --selftest). This tool does NOT touch the camera; it produces a file.

SCOPE NOTE: this signs the directory AS-IS. Modifying a component (Route B)
additionally requires updating that component's SHA-256 record (record +0x1C)
and re-encrypting it (5-round AES-128-CBC) — which needs the per-model AES key,
not yet recovered. Route A (SD loader) packages are signed the same way once
built. So this is the signing foundation; component surgery is a separate step.

Usage:
  python g95_resign.py --selftest
  python g95_resign.py --sign IN.upd -o OUT.upd
  python g95_resign.py --verify IN.upd --key project
  python g95_resign.py --verify IN.upd --key panasonic
"""
from __future__ import annotations
import argparse, hashlib, struct, sys, zlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes, serialization

# ---- P-256 (secp256r1) ----
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
A = -3 % P
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

PRIV_KEY_PATH = Path(r"E:\Hermes\lumix-g95-research\keys\g95_project_key.pem")
PUB_KEY_PATH = Path(r"E:\Hermes\lumix-g95-research\keys\g95_project_pubkey.bin")
PROGRAM_BIN = Path(r"E:\Hermes\lumix-g95-research\decoded\program.bin")
PANASONIC_KEY_OFF = 0x7EB8F6


def pt_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0: return None
    s = ((3*x1*x1 + A) * pow(2*y1, -1, P) if p1 == p2
         else (y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (s*s - x1 - x2) % P
    return (x3, (s*(x1 - x3) - y1) % P)


def pt_mul(k, p):
    r = None
    while k:
        if k & 1: r = pt_add(r, p)
        p = pt_add(p, p); k >>= 1
    return r


def verify_panasonic(digest: bytes, signature: bytes, pubkey_le: bytes) -> bool:
    """Panasonic convention: x/y/r/s AND the digest integer are all little-endian."""
    if len(digest) != 32 or len(signature) != 64 or len(pubkey_le) != 64:
        return False
    qx = int.from_bytes(pubkey_le[0:32], "little")
    qy = int.from_bytes(pubkey_le[32:64], "little")
    if (qy*qy - qx*qx*qx + 3*qx - B) % P != 0:
        return False  # not on curve
    r = int.from_bytes(signature[0:32], "little")
    s = int.from_bytes(signature[32:64], "little")
    if not (0 < r < N and 0 < s < N):
        return False
    z = int.from_bytes(digest, "little")
    w = pow(s, -1, N)
    R = pt_add(pt_mul(z*w % N, G), pt_mul(r*w % N, (qx, qy)))
    return R is not None and R[0] % N == r


def load_priv():
    return serialization.load_pem_private_key(PRIV_KEY_PATH.read_bytes(), password=None)


def load_pub_le() -> bytes:
    return PUB_KEY_PATH.read_bytes()


def load_panasonic_key() -> bytes:
    data = PROGRAM_BIN.read_bytes()
    return data[PANASONIC_KEY_OFF:PANASONIC_KEY_OFF + 64]


def der_to_rs(der: bytes):
    """Parse a DER ECDSA signature SEQUENCE { INTEGER r, INTEGER s } -> (r, s) ints."""
    if der[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    pos = 2
    if der[1] & 0x80:
        pos = 2 + (der[1] & 0x7F)
    if der[pos] != 0x02:
        raise ValueError("bad DER (no r INTEGER)")
    rlen = der[pos+1]; r = int.from_bytes(der[pos+2:pos+2+rlen], "big"); pos += 2 + rlen
    if der[pos] != 0x02:
        raise ValueError("bad DER (no s INTEGER)")
    slen = der[pos+1]; s = int.from_bytes(der[pos+2:pos+2+slen], "big")
    return r, s


def signed_message(upd: bytes) -> "tuple[bytes, int]":
    if upd[0:4] != b"UPD\x00":
        raise ValueError("not a UPD container (bad magic)")
    count = struct.unpack_from("<I", upd, 0x2E8)[0]
    end = 0x2EC + count * 0x5C
    if end > len(upd):
        raise ValueError(f"directory end 0x{end:X} beyond file 0x{len(upd):X}")
    return upd[0x2A0:end], count


def sign_directory(message: bytes, priv) -> bytes:
    """Sign with Panasonic's LE-digest convention; return 64-byte LE r||s."""
    sha = hashlib.sha256(message).digest()
    # cryptography uses a BIG-endian digest integer; feeding the reversed SHA makes
    # its z == int.from_bytes(sha,'little') == Panasonic's LE digest integer.
    der = priv.sign(sha[::-1], ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = der_to_rs(der)
    return r.to_bytes(32, "little") + s.to_bytes(32, "little")


def resign_upd(upd: bytes, priv) -> "tuple[bytes, int]":
    """Re-sign a UPD with the project key + refresh the outer CRC32. Returns new bytes."""
    out = bytearray(upd)
    message, count = signed_message(bytes(out))
    sig = sign_directory(message, priv)
    out[0x220:0x260] = sig
    crc = zlib.crc32(bytes(out[0x200:])) & 0xFFFFFFFF
    struct.pack_into("<I", out, 0x040, crc)
    return bytes(out), count


def check_crc(upd: bytes) -> bool:
    stored = struct.unpack_from("<I", upd, 0x040)[0]
    return stored == (zlib.crc32(upd[0x200:]) & 0xFFFFFFFF)


def verify_upd(upd: bytes, pubkey_le: bytes) -> bool:
    message, _ = signed_message(upd)
    return verify_panasonic(hashlib.sha256(message).digest(), upd[0x220:0x260], pubkey_le)


def cmd_selftest():
    print("=== GATE 2/3 re-signer self-test (offline, no camera) ===")
    stock = Path(r"E:\Hermes\lumix-g95-research\firmware-src\G95__V12.bin").read_bytes()
    pan = load_panasonic_key()
    proj_pub = load_pub_le()
    priv = load_priv()

    # 0) sanity: project pubkey on curve + matches priv
    qx = int.from_bytes(proj_pub[0:32], "little"); qy = int.from_bytes(proj_pub[32:64], "little")
    assert (qy*qy - qx*qx*qx + 3*qx - B) % P == 0, "project pubkey not on curve"

    # 1) stock CRC32 understanding
    print(f"[1] stock CRC32 @0x040 matches crc32([0x200,EOF)): {check_crc(stock)}")

    # 2) stock signature verifies with PANASONIC key
    ok_pan = verify_upd(stock, pan)
    print(f"[2] stock signature verifies with Panasonic key: {ok_pan}")

    # 3) re-sign stock with PROJECT key
    resigned, count = resign_upd(stock, priv)
    print(f"[3] re-signed stock (count={count}); signature bytes changed: "
          f"{resigned[0x220:0x260] != stock[0x220:0x260]}")

    # 4) re-signed verifies with PROJECT key, NOT with Panasonic
    ok_proj = verify_upd(resigned, proj_pub)
    ok_pan_after = verify_upd(resigned, pan)
    print(f"[4] re-signed verifies with PROJECT key: {ok_proj}  (must be True)")
    print(f"    re-signed verifies with Panasonic key: {ok_pan_after}  (must be False)")

    # 5) CRC32 refreshed + valid on the re-signed image
    print(f"[5] re-signed CRC32 valid: {check_crc(resigned)}  (must be True)")

    # 6) negative controls on the re-signed image
    bad = bytearray(resigned)
    m, _ = signed_message(bytes(bad))
    # flip a bit in the signed directory -> project verify must fail
    bad[0x2A0] ^= 1
    print(f"[6] tampered directory rejected by project key: "
          f"{not verify_upd(bytes(bad), proj_pub)}  (must be True)")

    all_ok = (check_crc(stock) and ok_pan and ok_proj and not ok_pan_after
              and check_crc(resigned) and not verify_upd(bytes(bad), proj_pub))
    print("\n=== SELFTEST", "PASS ✓ — re-signer produces valid project-signed UPDs ==="
          if all_ok else "FAIL ✗ — investigate ===")
    return 0 if all_ok else 1


def cmd_sign(inp: str, outp: str):
    upd = Path(inp).read_bytes()
    priv = load_priv()
    resigned, count = resign_upd(upd, priv)
    Path(outp).write_bytes(resigned)
    print(f"signed {inp} (count={count}) -> {outp}")
    print(f"  verifies with project key: {verify_upd(resigned, load_pub_le())}")
    print(f"  CRC32 valid: {check_crc(resigned)}")
    print(f"  output sha256: {hashlib.sha256(resigned).hexdigest()}")
    return 0


def cmd_verify(inp: str, which: str):
    upd = Path(inp).read_bytes()
    key = load_pub_le() if which == "project" else load_panasonic_key()
    ok = verify_upd(upd, key)
    print(f"{inp}: signature verifies with {which} key: {ok}  (CRC32 valid: {check_crc(upd)})")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--selftest", action="store_true")
    g.add_argument("--sign", metavar="IN.upd")
    g.add_argument("--verify", metavar="IN.upd")
    ap.add_argument("-o", "--out", help="output path (with --sign)")
    ap.add_argument("--key", choices=("project", "panasonic"), default="project",
                    help="which public key to verify against (with --verify)")
    args = ap.parse_args()

    if args.selftest:
        return cmd_selftest()
    if args.sign:
        if not args.out:
            ap.error("--sign requires -o OUTPUT")
        return cmd_sign(args.sign, args.out)
    if args.verify:
        return cmd_verify(args.verify, args.key)


if __name__ == "__main__":
    sys.exit(main())
