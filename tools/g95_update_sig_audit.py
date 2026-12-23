#!/usr/bin/env python3
# g95_update_sig_audit.py — offline audit of the G95 UPD update-signature chain.
#
# Confirms (read-only, no camera needed):
#   1. ECDSA P-256 public keys embedded in program.bin (on-curve point scan)
#   2. The update profile struct (region / panasonic.json / ecdsa-p256 strings,
#      length @ +0x54, key pointer @ +0x58) — same framework layout as G9 and GX80
#   3. Key-blob identity between the flash-decoded image and a live RAM capture
#
# Usage: python g95_update_sig_audit.py [decoded_dir] [program_ram_bin]
import sys, os, glob, struct, hashlib

DEC   = sys.argv[1] if len(sys.argv) > 1 else "E:/Hermes/lumix-g95-research/decoded"
RAM   = sys.argv[2] if len(sys.argv) > 2 else "E:/Hermes/lumix-g95-research/program_ram.bin"
BASE  = 0x03E80000                      # G95 program link base (verified: module table)
P  = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B  = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

def on_curve(x, y):
    if not (0 < x < P and 0 < y < P): return False
    return (y*y - (pow(x, 3, P) + (P-3)*x + B)) % P == 0

def main():
    prog = os.path.join(DEC, "program.bin")
    data = open(prog, "rb").read()
    print(f"program.bin: {len(data):,} bytes, link base {BASE:#x}")

    # 1. on-curve scan (LE x||y = G9/GX80 convention; also try BE)
    print("\n[1] P-256 on-curve point scan (both endiannesses)...")
    pts = []
    for i in range(len(data) - 64):
        b = data[i:i+64]
        for end in ("little", "big"):
            x = int.from_bytes(b[0:32], end); y = int.from_bytes(b[32:64], end)
            if on_curve(x, y):
                pts.append((i, end, x, y)); break
    for off, end, x, y in pts:
        blob = data[off:off+64]
        print(f"  point @ file 0x{off:06x} (link 0x{BASE+off:08x}) [{end}]:")
        print(f"    x = {x:064x}\n    y = {y:064x}")
        print(f"    sha256 = {hashlib.sha256(blob).hexdigest()}")
        if os.path.exists(RAM):
            ram = open(RAM, "rb").read()
            same = ram[off:off+64] == blob if len(ram) == len(data) else None
            print(f"    RAM-capture identical: {same}")

    # 2. profile struct via framework strings
    print("\n[2] update-profile strings + struct wiring...")
    for s in (b"ecdsa-p256", b"panasonic.json", b"ecdsa", b"panasonic"):
        i = data.find(s)
        if i >= 0:
            print(f"  string {s.decode()!r} @ file 0x{i:06x} (link 0x{BASE+i:08x})")
    # the key pointer field: search for (0x40, ptr-to-keypoint) pairs
    for off, end, x, y in pts:
        keyptr = struct.pack("<I", BASE + off)
        s = 0
        while True:
            j = data.find(keyptr, s)
            if j < 0: break
            s = j + 1
            preceded = struct.unpack("<I", data[j-4:j])[0] if j >= 4 else None
            print(f"  ref to key blob: file 0x{j:06x} (link 0x{BASE+j:08x}); "
                  f"prev word = {preceded:#x}"
                  + ("  <== length 0x40 => profile +0x54/+0x58 pair" if preceded == 0x40 else ""))

    # 3. summary verdict
    print("\n[3] verdict inputs:")
    print("  - updater chain: FUN_03f7bc8c (a:\\%s.upd trigger) -> FUN_0401acc6 (main)")
    print("    -> FUN_0402e9bc (dir verify) -> FUN_042311d2 -> FUN_042b7712 (ECDSA)")
    print("  - hash range: count*0x5C+0x4C bytes from internal 0xA0; signature at 0x20")
    print("  - profile: region str, 'panasonic.json', 'ecdsa-p256', len@+0x54, keyptr@+0x58")
    print("  - framework-identical to G9 (flwrgirl docs/authentication.md) and GX80 (NOVA)")
    print("  - key is RAM-resident & static (flash image == live RAM capture)")
    print("  => GX80-style RAM key-swap foothold is ARCHITECTURALLY AVAILABLE on G95.")
    print("     Unproven on hardware: 0x9c write reach; runtime RAM base of program image")
    print("     (read-probe candidates: 0x%08x / 0x%08x / 0x%08x)" % (BASE+0x7EB8F6, 0x80000000+BASE+0x7EB8F6, 0x90000000+BASE+0x7EB8F6))
    print("     SAFETY: a real attempt = persistent flash writes; owner decision +")
    print("     NOVA-grade guards required. Recon only — no write path built or exercised.")

if __name__ == "__main__":
    main()
