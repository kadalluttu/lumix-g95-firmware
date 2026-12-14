# G95 Ghidra analysis notes (link-base pass, 2026-12-13/14)

## Link bases (verified via literal-pool pointer scans)
- program.bin: **0x03E80000** (RAM alias 0x93E80000 = link + 0x90000000)
- postboot1: 0x047F0000, postboot2: 0x04C30000, postboot3: 0x05370000,
  postboot4: 0x05390000, postboot5: **0x053B0000** (load table at program file off 0x7EAD8C;
  chain-verified, sizes match manifest exactly)
- First Ghidra pass imported program.bin at 0x93E80000 (wrong); re-run at link bases succeeded
  (project ghidra2/g95link, outputs in ghidra-out2/).

## V-Log L menu gate (postboot5)
- Menu XML builder: **FUN_053dd76c** (0x053DD76C), emits `<photosettings>` items.
- V-Log L line format string: `<item id="menu_item_id_ph_sty_vlog_l" enable="%s" option="%s" />\r\n`
  at **0x0542B6B4**, referenced from format-pointer table at **0x053DF1DC** (table entries are
  PC/literal-derived; vlog_l entry = 0x053DF1E0).
- Emission pattern in decompile:
  `func_0x048b3fc8(buf, fmt, FUN_053ec926(piVar1[0x55]), FUN_053ec972(piVar1[0x68]))`
  - `piVar1 = DAT_053DD988` — runtime settings/menu-state struct pointer (slot holds a heap-ish
    value 0x08A9C9F8 in the static image => runtime-assigned; neighbors are "no"/"yes"/"<photosettings>" rodata).
  - **Field [0x55] (offset 0x154) = V-Log L enable flag** -> FUN_053EC926 = yes/no stringifier.
  - Field [0x68] = option value (gamma/LUT choice) -> FUN_053EC972.
  - Adjacent styles use [0x53]..[0x59] enable / [0x66]..[0x6C] option (scenery..l_bw_d block).
- `vlog_gamma` colormode enum string 0x0543481F referenced from table at 0x054375C4 (single hit).
- NOT yet traced: which function writes DAT_053DD988[0x55] (the model/capability decision).
  No absolute literal refs to the slot exist in the static image; writer search needs Ghidra
  xrefs-to-address over the full postboot5 + possibly postboot2.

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