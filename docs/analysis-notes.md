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

## Live service-USB session 2026-12-14 (afternoon) — runtime map VERIFIED
Camera in service mode (DISPLAY + AF/AE LOCK), USB 04DA:2370 WinUSB, owner present.
All ops read-only (0x35/0x5c). Key findings:
- **postboot5 RAM image @ 0x853B0000** (link 0x053B0000 + 0x80000000): byte-identical
  to decoded postboot5.bin incl. LOAD header; live `vlog_l` format string @ 0x8542B6B4;
  runtime literal slots (0x853DD258/674/988) hold SAME values as static (0x08A9C9F8/
  0x08A9D9BC) — no relocation. GX9-style +0x80000000 alias confirmed for G95 postboots.
- **Reader address aliasing**: 0x053B0000 ≡ 0x853B0000 ≡ 0x953B0000 (identical sha);
  0x0CA9C000 ≡ 0x0DA9C000 ≡ 0x0EA9C000 ≡ 0x0FA9C000 (identical high-entropy block —
  replicated data or decode alias, unresolved). Invalid 0x12345000 returns bus garbage
  (NOT zero-filled) => zeros are genuine memory reads.
- **program.bin internal copy table** (file 0x100–0x15C, link 0x03E80100): records of
  [source_end(link), dest_base, size, fn=0x03E800C8], all content-verified via captures:
  - 0x0477792C → 0x05EB0000, size 0x2A58C (program block; 98.8% match, diffs = runtime
    pointer patching)
  - 0x04B53AB8 → 0x07DF0000, size 0x782E4 (postboot1 block; 99.8% match)
  - 0x04FB815C → 0x08030000, size 0x30C580 (= postboot2 LOAD hdr w1−w3)
  - 0x05435F7C → 0x089B4000, size 0x49AC (= postboot5 LOAD hdr w1−w3; 99.1% match)
- **LOAD header semantics decoded**: w0='LOAD', w1=dest_end, w3=dest_base, w2=dest2,
  w4=dest_end, w5/w6=source link-range ends. postboot3: 0x089B0000×4 (zero-size);
  postboot4: 0x089B2000×4; postboot5: dest 0x089B4000–0x089B89AC.
- **0x08 window is live & reader-visible at 0x089Bxxxx**: postboot5 .data copy has
  runtime-patched flags (copy+0x0c: 0→1, +0x1c: 1→0) and a runtime pointer 0x08A7ECE0
  at copy+0x95; .bss words change WITHOUT user input (0x089B8658: 1→9, 0x089B87D0: 7→4
  over 2 min) — genuinely live state.
- **BUT struct region 0x08A9C000–0x08A9E000 reads ALL ZERO** (also 0x08A7E000 pointer
  target, 0x08AB2000, and 0x084/0x088/0x08A/0x08B/0x09C M-blocks). Coarse 4 MB scan of
  the 256 MB space: live code/data at 0x00000000 (loader3 vectors), 0x00400000,
  0x01C00000–0x02000000, 0x03E80000 (program), 0x04800000 (postboot1), 0x053B0000
  (postboot5), 0x05800000–0x05C00000 (LUTs/floats), 0x08C00000/0x09800000 (structured),
  0x0A800000–0x0FFFFFFF = uniform 'EHL OQSWY…' fill (unused SDRAM) EXCEPT
  0x0B800000 (distinct high-entropy block, sha caca6dcc…); 0x6C–0x70 = 0xEF fill.
- **loader3 @ physical 0** (vectors match reader view at 0x00000000): entry at 0 is a
  one-hop LDR-pc jump to 0x74; first ~1.2 KB = basic CP15 init only (SCTLR c1,c0,#0
  writes ×10, c0,c0,#5 MIDR reads ×9, cache ops, DFSR read); remaining ~39 KB = data
  tables (incl. 0x04-0x06 link-space refs, 0x0A00000x words). Recursive capstone sweep
  confirms **NO MPU/MMU remap setup in the bootloader** — any non-identity mapping of
  0x08A9C000 would have to come from program.bin's ThreadX boot (unexplored; Ghidra
  g95link has program auto-analyzed).
- **DTB**: Cortex-A7 SoC 'panasonic,pvc02v-brb'; Linux guest (root=/dev/mtdblock0,
  slram0=0x93100000+4MB, slram1=0x93500000+9MB, memory@90200000). RTOS owns 0x08/0x8x.

### Toggle test performed (owner present) — struct STILL zero
- Owner toggled the photo style to **V-LogL** while in service mode (style list
  in service mode offers V-LogL as selectable).
- Post-toggle captures (20261214T151743Z: 0x08A9C000–0x08A9E000; 151749Z:
  0x089B0000–0x089C0000): struct region **STILL ALL ZERO**; copy-region diff
  vs 151151Z = **0 bytes in 6 min** — the two spontaneously-changing .bss words
  (0x089B8658, 0x089B87D0) stopped changing, consistent with liveview paused
  while the menu is open.
- Firmware-wide V-Log string census: postboot5 gate `menu_item_id_ph_sty_vlog_l`
  + `vlog_gamma` param key (link 0x543481F pool); **postboot2 @ link 0x4FB4AA0**:
  recording-format/metadata name pool (V-LogL, HLG, MONOCHROME(_D), CINELIKE_V,
  LongGOP, FLAT, LPCM, "Panasonic/LEICA Static Metadata", %02X/%dx%d fmts);
  **rootfs1 @ 0x52FED**: "V-Log L" (Linux side); postboot1: "VLOG" service item.
- => Two live hypotheses remain:
  (a) **Service mode force-enables gated menu items** (common in service builds):
      the owner's toggle then proves nothing about normal mode.
  (b) **CPU reaches 0x08A9C000 through a different mapping than the service
      reader** (section-granular MPU remap): the builder read live non-zero data
      from 0x08A9C9F8 to render an enabled V-LogL item while the reader's flat
      view of that page is zero — yet 0x089Bxxxx (copy dests) is identity-visible,
      so a remap would have to be per-1MB-section (ARM section granularity:
      virtual 0x08A00000–0x08AFFFFF remapped elsewhere, 0x08900000 section identity).
- All ops this session were strictly read-only; nothing was written to the camera.

### DECISIVE TEST (pending owner)
Power-cycle the G95 to NORMAL mode (no button combo) and check the photo-style
list:
- **V-LogL selectable in normal mode** => G95 ships with V-Log L enabled; no
  unlock/write ever needed. Verify flat-log recording + metadata, then close
  the project as "already available".
- **Hidden/greyed in normal mode** => service mode masks the gate; the unlock
  is still needed and we must locate the struct's physical page (hypothesis b):
  recursive Ghidra disassembly of postboot5 init/writer paths + program boot
  code for MPU region setup; fingerprint-scan candidate live regions
  (0x08C/0x090/0x094/0x098 structured records; 0x0B800000 exception block)
  for menu-enum data after a style toggle diff.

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