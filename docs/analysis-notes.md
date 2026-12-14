# G95 Ghidra analysis notes (link-base pass, 2026-12-13/14)

## Link bases (verified via literal-pool pointer scans)
- program.bin: **0x03E80000** (RAM alias 0x93E80000 = link + 0x90000000)
- postboot1: 0x047F0000, postboot2: 0x04C30000, postboot3: 0x05370000,
  postboot4: 0x05390000, postboot5: **0x053B0000** (load table at program file off 0x7EAD8C;
  chain-verified, sizes match manifest exactly)
- First Ghidra pass imported program.bin at 0x93E80000 (wrong); re-run at link bases succeeded
  (project ghidra2/g95link, outputs in ghidra-out2/).

## Write primitive (2026-12-14)
- GX9 community proved RAM writes via USB op **0x9c** (two bytes/frame):
  `08 00 ff 9c <addr LE32> <data:2> <00 x4> <cs=sum(b1..b13)&255> <00>`;
  success ACK `0800ff01000000000000000000000000` (evidence:
  lumix-firmware-research docs/gx9-ram-write.md + evidence/gx9-ram-write-restore.json).
- `tools/g95_usb_probe_windows.py` now has an OPT-IN `--write` mode implementing
  the full guard pipeline: control read (0x35) -> block read (0x5c) ->
  original-value guard (`--expect-original`, required for real writes) ->
  single 0x9c attempt -> ACK check -> block readback (only target bytes may
  change) -> control re-read. `--write-dry-run` exercises the guard pipeline
  without sending. No auto-retry, ever. Selftest pins the GX9 frame layout.
- UNVERIFIED on G95: whether 0x9c is accepted, and whether the 0x08A9C000
  data region is service-readable/writable (probe first, read-only).

## Recording-limit reality check (2026-12-14)
- Panasonic official G95 specs: **no 29:59 stop limit**. SDXC: recording
  continues past 96 GB / 3 h 04 min (file is SPLIT, not stopped); SDHC:
  splits at 4 GB. CNET's "4GB/29m59s" column belongs to a lower-tier model
  (GX800-class), not the G95. Reddit/dpreview confirm G95 = unlimited per-clip;
  the G9's 29:59 limit was a regional/tax-era artifact Panasonic later removed.
- postboot2 SplitRecTime/MaxSplitSize = the clip-split machinery for that
  behaviour, not a stop enforcement.
- => The "30-min cap removal" goal is likely moot on G95; what users observe
  is clip splitting or thermal protection stops ("camera may stop recording
  to protect itself"). Confirm with owner before spending effort.

## V-Log L menu gate (postboot5) — FULLY MAPPED 2026-12-14
- Menu XML builder: **FUN_053dd76c** (0x053DD76C), emits `<photosettings>` items.
- **Menu-state struct base = fixed SDRAM address 0x08A9C9F8** (baked into the image;
  referenced via 4 literal-pool slots: 0x053DD258, 0x053DD674, 0x053DD988, 0x053E10E0).
  Struct spans >= 0xE70 bytes; fields are 4-byte enums (0=off/disabled, 1/2=on variants).
- V-Log L item: enable = **field [0x55] = byte offset 0x154 = addr 0x08A9CB4C**,
  option = field [0x68] = offset 0x1A0 = addr 0x08A9CB98.
- Converters: FUN_053EC926(x): x∈{1,2}→"yes" else "no" (slots 0x053ECC54/50);
  FUN_053EC972(x): x∈{1,2}→"detail" else "no_detail".
- Format string `<item id="menu_item_id_ph_sty_vlog_l" enable="%s" option="%s" />\r\n`
  at 0x0542B6B4 via slot 0x053DF1E0; emission call sites inside FUN_053DD76C
  (refs at 0x053DEF68/84/A2/C0). Photo-style enable fields [0x4D..0x59],
  option fields [0x60..0x6C] (byte offsets 0x134..0x1B0).
- FUN_053DD626: generic field-enable checker (fields 0xEA..0x160, returns yes/no ptrs).
- FUN_053DCE9A/FUN_053DCF3E: check fields 0xDA8..0xDD4 == 2 (feature-mode gate).
- **Unlock hypothesis**: write 1 (or 2) to 0x08A9CB4C at runtime => menu shows V-Log L.
  Open: who WRITES field [0x55] (re-evaluation risk => patch may be overwritten);
  whether 0x08A9C000 region is reachable via service-USB read/write (unprobed);
  whether the imaging pipeline actually honors vlog_gamma on G95 hardware.
- Recording-limit: CLOSED — no 29:59 stop exists on G95 (see reality check above);
  postboot2 SplitRecTime/MaxSplitSize is the clip-split machinery, not a cap.

## Recording-limit (29:59 cap) — CLOSED as "moot on G95" (see reality check above)
- postboot5 strings `video_rec_time [%d] >= [%d]` etc. are WLv (WiFi live-view) logs.
- Official specs: G95 has no 29:59 stop; only clip splitting (4 GB SDHC / 96 GB or
  3 h 04 min SDXC) and thermal protection. No further static tracing warranted
  unless the owner demonstrates an actual hard stop in a specific mode.

## Camera-session runbook (next service-USB session)
Prereq: G95 in service mode (hold DISPLAY + AF/AE LOCK while powering ON), USB connected.
1. READ-ONLY reachability: `--probe 0x08A9C000` (1 KiB block containing struct base).
   Expect success + data that does NOT look like ff-filled padding. Also probe
   0x08A9D000 for the sub-object region. If reads fail -> struct region not
   service-accessible; unlock path changes (find another writable alias or drop).
2. STRUCT SANITY: dump 0x08A9C000..0x08A9E000, parse words at base+0x134..0x1B0.
   Expect enum-ish values (0/1/2) in the photo-style enable block; field +0x154
   (V-Log L enable) should read 0000 (disabled).
3. WRITE DRY-RUN: `--write 0x08A9CB4C --write-data 0100 --expect-original 0000 --write-dry-run`
   -> validates the full guard pipeline (control read, block read, guard match)
   without sending 0x9c.
4. GUARDED UNLOCK (only after 1-3 pass, owner present):
   `--write 0x08A9CB4C --write-data 0100 --expect-original 0000`
   -> single attempt, ACK check, readback, control re-read. Then open the photo
   menu on the camera: V-Log L should appear. If readback shows the field reverted
   within seconds, a periodic re-sync overwrites it -> find the writer (then: patch
   the writer or re-write after each mode change).
5. RESTORE: write 0000 back to 0x08A9CB4C (or battery pull = stock, RAM-only).
Never send 0x70 or 0x38. Stop at first error; no retries.

## Tooling
- tools/ghidra/G95ExportFindings.java: per-program output subdirs, extended keywords
  (menu_item, gamma, sty_). Run via E:\Hermes\lumix-g95-research\run-ghidra-link.cmd.
- Exports: functions.tsv, strings.tsv, keyword_strings.tsv, keyword_xrefs.tsv, targeted_decompiled.c.