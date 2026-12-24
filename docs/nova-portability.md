# NOVA (github.com/frxncyyy/nova) — portability assessment for the G95

Assessed 2026-12-22 from the NOVA repo (v1.0.0, MIT + Commons Clause; webcam part
GPL-2.0). NOVA is an SD-card runtime mod for the **GX80/GX85/GX7 Mk II**: a
one-time modified firmware + SD loader v6 loads `GX80LDR.BIN` into RAM at
0x800000 on every card mount; NOVA then runs as a task (priority 150, 32 KiB
stack), patches RAM only, never writes flash/EEPROM. Remove card = stock camera.

## Verdict: NOT directly portable — different platform, and no foothold exists on the G95

| NOVA depends on (GX80) | G95 reality (our research) |
|---|---|
| Modified firmware accepting project-signed images + SD loader v6 hook at card mount | **No such entry point found.** G95 boot chain is zboot→loader1-3→program.bin (ThreadX SMP)→postboot modules; firmware update is UPD-container based; nothing loads arbitrary SD BINs at boot |
| Program linked @ 0x00020000, Thumb, uITRON-style kernel API on a ThreadX-like core, 4 cores (sdk/gx80.h hardcodes ~dozen v1.2/v1.3 addresses: fs_open, acre_tsk, dcache_clean, …) | Dual Cortex-A7 **SMP** ThreadX 5.6 + embedded Linux guest + APU + focus coproc; ARM/Thumb mix; different kernel service layout — every sdk address is GX80-only |
| One hardware 3D LUT (9×9×9 YCbCr) in the colour stage, edited via register-image hook | No LUT-import infrastructure at all (confirmed: not a LUMIX Lab model, no .cube parser in any of 38 components). APU region 0x058–0x05C CONFIRMED = audio DSP (audio_venus_extif), NOT a LUT. BUT G95 has film-style colour modes (FILMLIKE_1/2/3, CINELIKE_D/V) + photo styles + Creative Control → colour stage exists; hardware 3D-LUT w/ writable custom mode UNCONFIRMED offline (stringless; needs deep RE). See analysis-notes.md 'Colour-pipeline RE (2026-12-24)' |
| Feature set: V-Log L, 29:59 removal, open gate 4K, 4K bitrates, hidden FHD qualities | V-Log L already **native** on G95; no 30-min limit exists (clip-split only); 4K60/C4K/10-bit/HEVC **hardware-walled**; open-gate/sensor patches are GX80-sensor-specific |
| GX80 OSD buffers + present-path hooks for its menu/HUD | G95 menu is the postboot5 XML builder (`<photosettings>`); display ownership mechanics unrelated |
| Installer + signing key for GX80 updater protocol | G95 updater protocol unexplored for custom images; flashing risk outside our RAM-only safety scope |

The NOVA author explicitly invites ports ("everything you need to start is in
this repository"), but a G95 port would first need a **foothold discovery**
effort (custom-signed firmware acceptance and/or an SD auto-exec hook) that we
have not found and that sits outside the current battery-pull-is-stock safety
envelope.

## What IS worth reusing (model-independent assets)

1. **LUT maths C code** — `developer/src/lutc.c` (integer compose/blend/luma
   routines, tested vs float reference), `cube.c` (on-camera .cube parsing,
   2..65 nodes, trilinear), `cube2gx3.py` (least-squares fit of a 13³ cube to
   the camera's 9×9×9 grid, mean ΔE2000 1.43→0.77 vs point sampling). Directly
   relevant to OPEN THREAD 2: if the APU region 0x058–0x05C turns out to host a
   3D-LUT stage, this is the proven reference implementation for feeding it.
2. **Film data + generators** — `NOVALUTS.BIN` (326 tables), t3mujinpack-based
   film emulations, `gen/mkfilms.py`, `gen/mkluts.py`. Asset data; reusable for
   G95 post workflows and any future APU-LUT experiments.
3. **port13 relocation methodology** — `tools/port13/` (extract_addrs.py
   inventories every firmware literal; fwreloc.py relocates by function-hash
   match with high/medium/REFUSE classes, "never guesses"; manual_v13.tsv for
   hand-verified exceptions). A good template for G95 firmware-version delta
   work and for any future G95 patch set that must survive firmware updates.
4. **Test/safety discipline** — original-bytes-checked hooks (refuse rather
   than guess), crash-loop breaker (`NOVA.RUN` = starting/ready/skipped), safe
   start (DISP held), Unicorn emulator running the REAL binary against REAL
   firmware images + live RAM dumps (emu.py, 189/189). Maps onto our existing
   rules (emulate before hardware; guarded writes); the emu.py pattern is the
   model for a future G95 emulator harness.
5. **UX concepts** — film shelf/canisters, S9-style menu bridge with per-row
   handover + invariant-byte checks, HUD compositor, NOVA.CFG autosave format.
   Concept references only; G95 menu internals are different.

## Bottom line

NOVA cannot run on (and its code cannot be dropped into) the G95 — the platform
mismatch is total and, more importantly, the G95 has no known SD-boot foothold.
Its durable value for us is the LUT pipeline code + film data (feeds Thread 2 if
the APU has a 3D-LUT stage), the port13 "never guess" relocation methodology,
and its emulator-first safety discipline. A true "NOVA for G95" would be a new
project starting with foothold discovery, not a port.

## Feature-by-feature feasibility on the G95 (2026-12-23)

Every NOVA *runtime* feature rides its SD-boot foothold (GX80LDR.BIN loaded by
the patched loader). The G95 has no equivalent — so ALL camera-side features
below are gated behind creating that foothold first (see tiers). Several
NOVA features are moot or walled on the G95 regardless:

| NOVA feature | G95 status | What it would take |
|---|---|---|
| V-Log L | **Already native** (verified) | Nothing |
| Remove 29:59 limit | **Moot** — G95 has no such cap (split at 4 GB/96 GB/3 h 04 only) | Nothing |
| Open gate 4K | **Likely hardware-walled** — G95 video pipeline is 4K30 with ~1.25x crop (sensor readout verdict); GX80 open-gate patched GX80 sensor timing | Almost certainly not achievable even with a foothold |
| 4K60 / C4K / 10-bit / HEVC extras | **Hardware-walled** (Class B verdict: 2019 sensor/encoder limits) | Not achievable in software |
| Film simulation (82 films via hardware 3D LUT) | No user LUT pipeline; APU LUT region 0x058–0x05C unexplored (Thread 2) | Foothold + APU LUT-stage discovery; NOVA's `lutc.c`/`cube.c`/`cube2gx3.py` are ready references |
| Real-time .cube import | **No .cube parser exists** in any of 38 components (verified) | Foothold + parser injection (NOVA carries one) |
| 4K bitrate raise / hidden FHD qualities | Class A candidates (algorithm/metadata switches) — unproven | Foothold OR possibly SD-side if gating consults MODELINF.DAT (unexplored); offline gating analysis first |
| S9-style menu bridge | G95 menu = postboot5 XML builder; NOVA's bridge is GX80-menu-specific | Foothold + full UI rework; low value |
| USB webcam 1080p | G95 UVC capability unknown | Foothold + pipeline work |
| Crash-loop breaker / safe start / NOVA.CFG autosave | Design patterns | Reusable as-is if a foothold ever exists |

**Post-side alternative (no camera modification at all):** NOVA's film assets
(NOVALUTS.BIN tables, t3mujinpack-derived emulations, .cube collections) are
model-independent — usable today in Miaw's post workflows (Luminar Neo /
RawTherapee LUT grading), which is what the astro pipeline already does.

## Tiers toward "NOVA features on the G95"

- **Tier 0 — inside the current envelope (no writes, no flash):** offline
  Thread-3 gating analysis (Class A candidates: which video formats/qualities
  are metadata-gated vs encoder-walled) + MODELINF.DAT SD exploration
  (reversible SD-side capability declarations; caution: bad file could corrupt
  recordings). Post-side film LUT workflows.
- **Tier 1 — foothold reconnaissance (read-only RE + one owner-decided write
  test):** map the G95 boot chain for a viable hook point (the GX80 loader6
  hooked one `bl` in program + blob at 0x3f000; the G95 equivalent must use
  program.bin's SD fs layer — the updater's `a:\*.upd` path proves fs access
  exists in program); prove the 0x9c write primitive with a **same-value write**
  (expect-original = current, data = current → zero state change) — this is a
  WRITE, owner decision required.
- **Tier 2 — persistent modification (owner decision, brick risk):** re-sign
  package builder (UPD format + AES-128-5r key + ECDSA project key — all in
  hand), two-package flash sequence (key → loader, GX80-proven pattern),
  recovery path ("identical" package) tested BEFORE any first flash. Then the
  feature rework above, NOVA-codebase as reference.

Tier 2 is a multi-week project with real bricking risk; Tier 0/1 are safe and
inform every Tier-2 decision.
