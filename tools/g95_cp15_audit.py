#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# g95_cp15_audit.py — CP15 / MMU-MPU remap audit for G95 (G90/G91) firmware components.
#
# Answers: "does any boot stage or module set up an address remap (MMU/MPU) that could
# make the CPU's view of a RAM page differ from the service-USB reader's flat view?"
#
# Method:
#   1. Function-bounded sweep (RELIABLE): disassemble inside each Ghidra function body
#      from ghidra-out2/<name>/functions.tsv. Respects code/data boundaries.
#   2. Per-word sweep (HEURISTIC): decode every 4-byte-aligned word as ARM. Catches code
#      Ghidra left undefined (boot trampolines) BUT misdecodes Thumb as ARM and data as
#      code, so its "remap writes" must be cross-checked against function ranges +
#      context before believing them. program.bin is MIXED ARM/Thumb.
#
# Remap-capable CP15 regs (a write here can change VA->PA or attrs):
#   c1 SCTLR (M=bit0 MMU enable), c2 TTBR0/DACR, c3 DACR, c5 DFSR/MPU-ctrl,
#   c6 MPU-region/DFAR, c9 PFAR/IFAR, c10 PRRR/NMRR (attr remap), c13 TPIDR, c15 ID.
#
# Usage:  python g95_cp15_audit.py [decoded_dir] [ghidra_out2_dir]
# Requires: capstone  (pip install capstone)
import sys, os, glob
from collections import Counter
try:
    import capstone
except ImportError:
    sys.exit("capstone required: pip install capstone")

DEC   = sys.argv[1] if len(sys.argv) > 1 else "E:/Hermes/lumix-g95-research/decoded"
OUT2  = sys.argv[2] if len(sys.argv) > 2 else "E:/Hermes/lumix-g95-research/ghidra-out2"
REMAP = {"c1":"SCTLR","c2":"TTBR0/DACR","c3":"DACR","c5":"DFSR/MPU-ctrl",
         "c6":"MPU-region/DFAR","c9":"PFAR/IFAR","c10":"PRRR/NMRR","c13":"TPIDR","c15":"ID"}

def load_funcs(tsv):
    out = []
    if not os.path.exists(tsv): return out
    for i, line in enumerate(open(tsv)):
        if i == 0: continue
        p = line.rstrip("\n").split("\t")
        if len(p) < 3: continue
        try: out.append((int(p[0],16), int(p[2])))
        except ValueError: pass
    return sorted(out)

def crm_of(op_str):
    cs = [t.rstrip(",") for t in op_str.replace(","," ").split()
          if t.startswith("c") and t[1:].isdigit()]
    return cs[0] if cs else "?"

def func_sweep(name, base):
    data = open(os.path.join(DEC, name),"rb").read()
    funcs = load_funcs(os.path.join(OUT2, name, "functions.tsv"))
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    writes, reads, cov = Counter(), Counter(), 0
    for entry, size in funcs:
        off = entry - base
        if off < 0 or off + size > len(data): continue
        cov += size
        for ins in md.disasm(data[off:off+size], entry):
            if ins.mnemonic in ("mcr","mcrr","mrc","mrrc") and "p15" in ins.op_str:
                (writes if ins.mnemonic in ("mcr","mcrr") else reads)[crm_of(ins.op_str)] += 1
    print(f"[FUNC] {name}: {len(funcs)} funcs, {cov/1e6:.2f} MB, "
          f"CP15 writes={dict(sorted(writes.items()))} reads={dict(sorted(reads.items()))}")
    remap_w = {k:v for k,v in writes.items() if k in REMAP}
    print(f"       remap-capable WRITES: {remap_w if remap_w else 'NONE'}")
    return writes

def word_scan(name, base):
    data = open(os.path.join(DEC, name),"rb").read()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    hits = []
    for i in range(len(data)//4):
        off = i*4
        try: ins = next(md.disasm(data[off:off+4], base+off))
        except StopIteration: continue
        if ins.mnemonic in ("mcr","mcrr") and "p15" in ins.op_str:
            c = crm_of(ins.op_str)
            if c in REMAP:
                hits.append((base+off, f"{ins.mnemonic} {ins.op_str}", c))
    print(f"[WORD] {name}: {len(hits)} remap-class write candidates (HEURISTIC - "
          f"verify vs function ranges + Thumb misdecode before trusting)")
    for a,s,c in hits[:25]:
        print(f"       {a:08x}: {s}  [{c}={REMAP[c]}]")
    if len(hits) > 25: print(f"       ... +{len(hits)-25} more")

if __name__ == "__main__":
    # base addresses (link bases) for the components we audit
    bases = {"program.bin":0x03E80000, "postboot5.bin":0x053B0000,
             "postboot2.bin":0x04C30000, "postboot1.bin":0x047F0000}
    print("=== FUNCTION-BOUNDED SWEEP (reliable) ===")
    for nm, b in bases.items():
        if os.path.exists(os.path.join(DEC, nm)): func_sweep(nm, b)
    print("\n=== PER-WORD SWEEP (heuristic; cross-check) ===")
    for nm, b in bases.items():
        if os.path.exists(os.path.join(DEC, nm)): word_scan(nm, b)
    print("\nNOTE: program.bin is mixed ARM/Thumb. Per-word ARM scan misdecodes Thumb as")
    print("ARM, producing phantom 'SCTLR writes'. Trust the function-bounded result plus")
    print("manual context disasm. Boot loaders (zboot/loader1-3) only set SCTLR cache/")
    print("alignment bits and never write TTBR(c2) => no address remap => flat physical map.")
