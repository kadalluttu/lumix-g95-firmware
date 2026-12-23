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
| One hardware 3D LUT (9×9×9 YCbCr) in the colour stage, edited via register-image hook | No LUT-import infrastructure at all (confirmed: not a LUMIX Lab model, no .cube parser in any of 38 components). APU float/LUT region 0x05800000–0x05C00000 exists but format unknown (OPEN THREAD 2) |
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
