#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""g95_thread2_probe.py — Thread 2: is the APU float region a programmable 3D-LUT stage?

Thread 2 question: NOVA added in-camera film simulation to the GX80 by injecting a
.cube parser and driving the GX80's HARDWARE 3D-LUT stage. Can the G95 do the same?
That hinges on whether the runtime RAM region 0x05800000-0x05C00000 (referenced by
program.bin's image pipeline and apu_inst) is a structured LUT/tone-curve stage —
or just audio-DSP float scratch / unused RAM.

This tool is READ-ONLY. It captures the referenced sub-regions twice (stability
test) through the proven g95_usb_probe_windows.py --capture path, then analyses the
bytes for float/LUT/grid/curve structure. It never writes to the camera.

Capture windows (default) cluster around every address the firmware actually refs:
  program.bin: 0x05800000 (base, 188 refs), 0x05808800 (36 refs), 0x05840000,
               0x05aa0000, 0x05b80000
  apu_inst:    0x05a10020, 0x05b90020, 0x05bd0014
Each window is 8 KiB, captured in 2 passes ~4 s apart. If a window reads as all
zeros or fails, the region is not service-readable there (itself a finding).

Usage:
  python g95_thread2_probe.py --plan
  python g95_thread2_probe.py --capture          # targeted windows (default)
  python g95_thread2_probe.py --capture --full   # whole 0x058-0x05C (4 MiB, slower)
  python g95_thread2_probe.py --analyze <capture_dir>
  python g95_thread2_probe.py --selftest         # validate the analyzer offline
"""
from __future__ import annotations
import argparse, array, json, math, re, struct, subprocess, sys, time
from collections import Counter
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "g95_usb_probe_windows.py"
WORKSPACE = Path(r"E:\Hermes\lumix-g95-research")
REG_LO, REG_HI = 0x05800000, 0x05C00000
WIN = 0x2000  # 8 KiB per window

# (start, label) — every address the firmware references, clustered.
DEFAULT_WINDOWS = [
    (0x05800000, "prog_base_188refs"),
    (0x05808000, "prog_05808800_36refs"),
    (0x05840000, "prog_05840000_102refs"),
    (0x05aa0000, "prog_05aa0000_51refs"),
    (0x05b80000, "prog_05b80000_65refs"),
    (0x05a10000, "apu_inst_05a10020"),
    (0x05b90000, "apu_inst_05b90020_LUTpattern"),
    (0x05bd0000, "apu_inst_05bd0014"),
]


# ----------------------------- analysis core -----------------------------
def _floats(words):
    """Interpret 32-bit LE words as float32; return list (finite only flagged)."""
    out = []
    for w in words:
        f = struct.unpack("<f", struct.pack("<I", w & 0xFFFFFFFF))[0]
        out.append(f)
    return out


def analyze_bytes(data: bytes) -> dict:
    """Compute structural metrics on a captured window."""
    n = len(data)
    nw = n // 4
    words = array.array("I")
    words.frombytes(data[: nw * 4])
    if sys.byteorder != "little":
        words.byteswap()

    zero_words = sum(1 for w in words if w == 0)
    zero_frac = zero_words / max(1, nw)

    floats = _floats(words)
    finite = [f for f in floats if math.isfinite(f)]
    finite_frac = len(finite) / max(1, nw)
    # "plausible" LUT/coeff float: finite and exponent in a broad working range
    # (~2^-37 .. 2^18). Random 32-bit data lands here only ~15% of the time.
    plausible = 0
    exp_hist = Counter()
    for f in finite:
        if f == 0.0:
            continue
        bits = struct.unpack("<I", struct.pack("<f", f))[0]
        e = (bits >> 23) & 0xFF
        exp_hist[e] += 1
        if 90 <= e <= 145:
            plausible += 1
    plausible_frac = plausible / max(1, nw)
    # exponent concentration: dominant exponent bin share of finite floats
    mode_frac = (exp_hist.most_common(1)[0][1] / len(finite)) if (finite and exp_hist) else 0.0

    # longest monotonic run over the float sequence (tone-curve signal)
    best = cur = 1
    direction = 0
    for i in range(1, len(floats)):
        a, b = floats[i - 1], floats[i]
        if not (math.isfinite(a) and math.isfinite(b)):
            cur = 1
            continue
        d = 1 if b > a else (-1 if b < a else 0)
        if d == 0:
            cur += 1
        elif direction == 0 or d == direction:
            cur += 1
            if d: direction = d
        else:
            cur = 2
            direction = d
        best = max(best, cur)
    mono_frac = best / max(1, len(floats))

    # byte entropy
    cnt = Counter(data)
    ent = -sum((c / n) * math.log2(c / n) for c in cnt.values()) if n else 0.0

    return {
        "bytes": n, "zero_frac": round(zero_frac, 3),
        "finite_float_frac": round(finite_frac, 3),
        "plausible_float_frac": round(plausible_frac, 3),
        "exponent_mode_frac": round(mode_frac, 3),
        "monotonic_frac": round(mono_frac, 3),
        "entropy": round(ent, 2),
    }


def classify(m: dict, stability: float | None) -> str:
    """Heuristic verdict for one window, given metrics + cross-pass stability."""
    if m["zero_frac"] > 0.90:
        return "UNUSED (all/mostly zero — not a populated LUT; region may be unwritten here)"
    if stability is not None and stability < 0.5:
        return f"VOLATILE (only {stability:.0%} identical across passes — per-frame scratch/transient, NOT a static LUT)"
    if m["plausible_float_frac"] > 0.5 and m["entropy"] < 7.4:
        extra = " + MONOTONIC CURVE (tone-curve candidate)" if m["monotonic_frac"] > 0.3 else ""
        return f"FLOAT DATA (plausible-float {m['plausible_float_frac']:.0%}, low entropy) — LUT/coeff candidate; inspect for grid{extra}"
    if m["monotonic_frac"] > 0.4:
        return "MONOTONIC CURVE (tone-curve candidate)"
    if m["finite_float_frac"] > 0.6 and m["entropy"] >= 7.4:
        return "AMBIGUOUS (many finite floats but high entropy — could be packed/compressed, not a smooth LUT)"
    return f"NOT CLEARLY FLOAT/LUT (plausible-float {m['plausible_float_frac']:.0%}, entropy {m['entropy']}) — likely integer data, audio scratch, or unrelated"


def stability_of(a: bytes, b: bytes) -> float:
    """Fraction of 4-byte words identical between two passes."""
    if len(a) != len(b):
        return 0.0
    nw = len(a) // 4
    wa = array.array("I"); wa.frombytes(a[: nw * 4])
    wb = array.array("I"); wb.frombytes(b[: nw * 4])
    same = sum(1 for i in range(nw) if wa[i] == wb[i])
    return same / max(1, nw)


# ----------------------------- capture -----------------------------
def run_tool(args, timeout=600):
    cmd = [sys.executable, str(TOOL)] + args
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def capture_window(start: int, end: int):
    """One read-only --capture of [start,end); returns (bytes|None, readable_bool)."""
    rc, out = run_tool(["--capture", hex(start), hex(end)])
    m = re.search(r"session:\s*(.+?)[\\/]session\.zip", out)
    if not m:
        return None, False
    mem = Path(m.group(1).strip()) / "memory.bin"
    if not mem.exists():
        return None, False
    return mem.read_bytes(), True


def cmd_plan(full: bool):
    print("Thread-2 capture plan (READ-ONLY):")
    if full:
        print(f"  FULL: [{REG_LO:#010x}, {REG_HI:#010x})  ({(REG_HI-REG_LO)//1024} KiB), 2 passes")
    else:
        for s, lab in DEFAULT_WINDOWS:
            print(f"  [{s:#010x}, {s+WIN:#010x})  {WIN//1024} KiB  — {lab}")
    print("\nEach window captured twice (~4 s apart) for the stability test.")
    print("Reads go through g95_usb_probe_windows.py --capture (0x5c absolute block reads).")
    print("No writes. Camera must be in service mode + WinUSB.")


def cmd_capture(full: bool, passes: int):
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    outdir = WORKSPACE / "captures" / "thread2" / stamp
    outdir.mkdir(parents=True, exist_ok=True)
    windows = [(REG_LO, REG_HI, "full")] if full else [(s, s + WIN, lab) for s, lab in DEFAULT_WINDOWS]
    meta = {"stamp": stamp, "full": full, "passes": passes, "windows": []}
    for start, end, lab in windows:
        print(f"capturing [{start:#010x},{end:#010x}) {lab} ...", flush=True)
        blobs = []
        for p in range(passes):
            blob, readable = capture_window(start, end)
            if blob is None:
                print(f"   pass {p+1}: READ FAILED (region not service-readable here?)")
                blobs.append(None)
            else:
                (outdir / f"{lab}_p{p+1}.bin").write_bytes(blob)
                blobs.append(blob)
                _arr = array.array("I")
                _arr.frombytes(blob[: (len(blob) // 4) * 4])
                z = sum(1 for w in _arr if w == 0) / max(1, len(blob) // 4)
                print(f"   pass {p+1}: {len(blob):,} B  zero_frac={z:.2f}")
            if p + 1 < passes:
                time.sleep(4)
        stab = None
        if blobs and blobs[0] is not None and len(blobs) > 1 and blobs[1] is not None:
            stab = stability_of(blobs[0], blobs[1])
            print(f"   stability pass1<->pass2: {stab:.1%} identical")
        meta["windows"].append({"label": lab, "start": hex(start), "end": hex(end),
                                "stability": stab})
    (outdir / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"\ncapture saved -> {outdir}")
    print(f"next: python g95_thread2_probe.py --analyze {outdir}")
    return 0


def cmd_analyze(dirpath: str):
    d = Path(dirpath)
    metas = {}
    for f in sorted(d.glob("*_p1.bin")):
        lab = f.name[:-len("_p1.bin")]
        p2 = d / f"{lab}_p2.bin"
        a = f.read_bytes()
        b = p2.read_bytes() if p2.exists() else None
        m = analyze_bytes(a)
        stab = stability_of(a, b) if b else None
        metas[lab] = (m, stab, classify(m, stab))
    if not metas:
        print(f"no *_p1.bin captures found in {d}")
        return 1
    print(f"=== Thread-2 analysis of {d} ===")
    for lab, (m, stab, verdict) in metas.items():
        print(f"\n[{lab}]  stability={'' if stab is None else format(stab,'.1%')}")
        print(f"   zero={m['zero_frac']}  plausible_float={m['plausible_float_frac']}  "
              f"mono={m['monotonic_frac']}  entropy={m['entropy']}")
        print(f"   => {verdict}")
    # overall roll-up
    print("\n=== OVERALL ===")
    verdicts = [v for (_, _, v) in metas.values()]
    if any("FLOAT DATA" in v or "MONOTONIC" in v for v in verdicts):
        print("THREAD 2: at least one window shows FLOAT/LUT-or-curve structure.")
        print("  -> in-camera film simulation is PLAUSIBLE. Next: map the grid layout")
        print("     (NOVA cube2gx3.py fits films to the camera's LUT grid), then a")
        print("     guarded write experiment is a separate owner decision.")
    elif any("VOLATILE" in v for v in verdicts) and not any("FLOAT DATA" in v for v in verdicts):
        print("THREAD 2: windows are VOLATILE (per-frame scratch) — consistent with")
        print("  audio/transient buffers, not a static LUT. Likely CLOSES Thread 2.")
    elif all("UNUSED" in v for v in verdicts):
        print("THREAD 2: all windows read zero/unused — region not populated (or not")
        print("  service-readable). Likely CLOSES Thread 2 (no LUT stage to drive).")
    else:
        print("THREAD 2: INCONCLUSIVE — windows are not clearly float/LUT/curve.")
        print("  Review per-window metrics; may need a different region or --full capture.")
    return 0


# ----------------------------- self-test (offline) -----------------------------
def cmd_selftest():
    print("=== analyzer self-test (synthetic data, offline) ===")
    import random
    random.seed(1234)
    ok = True

    # 1) synthetic 9x9x9x3 float32 LUT, values in [0,1] (smooth) -> FLOAT DATA
    lut = bytearray()
    for z in range(9):
        for y in range(9):
            for x in range(9):
                for c in range(3):
                    v = (x / 8.0) * 0.6 + (y / 8.0) * 0.2 + (z / 8.0) * 0.2
                    lut += struct.pack("<f", v)
    m = analyze_bytes(bytes(lut)); v = classify(m, 1.0)
    good = "FLOAT DATA" in v
    ok &= good; print(f"[LUT grid]      plausible={m['plausible_float_frac']} ent={m['entropy']} -> {'PASS' if good else 'FAIL'}: {v}")

    # 2) synthetic monotonic tone curve (gamma-like floats) -> MONOTONIC/CURVE
    curve = bytearray()
    for i in range(512):
        curve += struct.pack("<f", (i / 511.0) ** 0.45)
    m = analyze_bytes(bytes(curve)); v = classify(m, 1.0)
    good = ("MONOTONIC" in v) or ("FLOAT DATA" in v)
    ok &= good; print(f"[tone curve]    mono={m['monotonic_frac']} -> {'PASS' if good else 'FAIL'}: {v}")

    # 3) random bytes (audio-like scratch) -> NOT CLEARLY FLOAT
    rnd = bytes(random.getrandbits(8) for _ in range(8192))
    m = analyze_bytes(rnd); v = classify(m, 1.0)
    good = ("NOT CLEARLY FLOAT" in v) or ("AMBIGUOUS" in v)
    ok &= good; print(f"[random bytes]  plausible={m['plausible_float_frac']} ent={m['entropy']} -> {'PASS' if good else 'FAIL'}: {v}")

    # 4) all zeros -> UNUSED
    m = analyze_bytes(bytes(8192)); v = classify(m, 1.0)
    good = "UNUSED" in v
    ok &= good; print(f"[zeros]         zero={m['zero_frac']} -> {'PASS' if good else 'FAIL'}: {v}")

    # 5) volatility: two different random passes -> VOLATILE
    r1 = bytes(random.getrandbits(8) for _ in range(4096))
    r2 = bytes(random.getrandbits(8) for _ in range(4096))
    stab = stability_of(r1, r2); v = classify(analyze_bytes(r1), stab)
    good = "VOLATILE" in v
    ok &= good; print(f"[volatile]      stability={stab:.1%} -> {'PASS' if good else 'FAIL'}: {v}")

    # 6) stable float region: same LUT both passes -> high stability, FLOAT DATA
    stab = stability_of(bytes(lut), bytes(lut)); v = classify(analyze_bytes(bytes(lut)), stab)
    good = stab > 0.99 and "FLOAT DATA" in v
    ok &= good; print(f"[stable LUT]    stability={stab:.1%} -> {'PASS' if good else 'FAIL'}: {v}")

    print("\n=== SELFTEST", "PASS ✓ — analyzer discriminates LUT/curve/scratch/unused/volatile ==="
          if ok else "FAIL ✗ — tune thresholds ===")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan", action="store_true")
    g.add_argument("--capture", action="store_true")
    g.add_argument("--analyze", metavar="DIR")
    g.add_argument("--selftest", action="store_true")
    ap.add_argument("--full", action="store_true", help="capture whole 0x058-0x05C (with --capture)")
    ap.add_argument("--passes", type=int, default=2, help="capture passes for stability (default 2)")
    args = ap.parse_args()

    if args.selftest:
        return cmd_selftest()
    if args.plan:
        return cmd_plan(args.full)
    if args.capture:
        return cmd_capture(args.full, args.passes)
    if args.analyze:
        return cmd_analyze(args.analyze)


if __name__ == "__main__":
    sys.exit(main())
