# G95 Ghidra analysis notes (link-base pass, 2026-12-13/14)

## Link bases (verified via literal-pool pointer scans)
- program.bin: **0x03E80000** (RAM alias 0x93E80000 = link + 0x90000000)
- postboot1: 0x047F0000, postboot2: 0x04C30000, postboot3: 0x05370000,
  postboot4: 0x05390000, postboot5: **0x053B0000** (load table at program file off 0x7EAD8C;
  chain-verified, sizes match manifest exactly)
- First Ghidra pass imported program.bin at 0x93E80000 (wrong); re-run at link bases succeeded
  (project ghidra2/g95link, outputs in ghidra-out2/).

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
- Recording-limit: OSD only has 12h loop-rec message; postboot2 STC has SplitRecTime/
  MaxSplitSize (clip-split). 29:59 enforcement NOT yet located.

## Recording-limit (29:59 cap) — open
- postboot5 strings: `video_rec_time [%d] >= [%d]` @ 0x053CEAAC, `<` @ 0x053CEAD0,
  `=` @ 0x053CEAF0, `Get/Set gWlvVideoRecTime=%d[sec]` @ 0x053D4D34/54.
  **No pointer refs found in postboot5** — these are WLv (WiFi live-view) rec-time logs, likely
  NOT the main recording cap. Main cap enforcement probably in program.bin or postboot2;
  no 'rec_time'/'limit'/'29:59' keyword strings found in program.bin's export (only NOTIFY_OVERHEAT).
- Next: search postboot2 (0x04C30000) for rec-limit logic; check OSD error strings in osddata/osdover
  for the "recording has stopped" message and trace backwards.

## Tooling
- tools/ghidra/G95ExportFindings.java: per-program output subdirs, extended keywords
  (menu_item, gamma, sty_). Run via Temp/lumix-g95-research/run-ghidra-link.cmd.
- Exports: functions.tsv, strings.tsv, keyword_strings.tsv, keyword_xrefs.tsv, targeted_decompiled.c.