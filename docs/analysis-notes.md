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
  w4=dest_end, w5/w6=source link-range ends. **[CORRECTED 2026-12-22 by module-loader
  decode — see Thread-1 section: w1=BSS start, w2=BSS/footprint end, w3=.data RAM dest,
  w5/w6=source link range; w1/w2 are the BSS zero-fill bounds, not dest_end/dest2.]**
  postboot3: 0x089B0000×4 (zero-size);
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

### RESOLVED: V-Log L is NATIVE on G95 — unlock premise false (official evidence, 2026-12-14)
- Panasonic NA launch press release: "4:2:0 / 8-bit log recording is available
  with the **pre-installed V-Log L**" — 12 stops DR.
- imaging-resource review (May 2019, $1197 launch): "V-LogL included" (pro);
  "second Lumix camera after the GH5S to offer it pre-installed"; cons note
  "No 4K 60p" + cropped (~1.25x) 4K30.
- Panasonic CN spec page photo-style list: 标准/生动/自然/单色/L.单色/L.单色 D/
  风景/肖像/自定义/Cinelike D/Cinelike V/**V-LogL**.
- Owner's service-mode toggle to V-LogL = consistent with native availability.
- => Nothing to unlock; the RAM write was never needed for V-Log L. The
  struct-zero mystery (reader sees 0 at 0x08A9C9F8 while the live menu renders)
  remains a research curiosity, not a blocker.
- Closing confirmation (owner): power-cycle to NORMAL mode, verify V-LogL in the
  photo-style list, record a short clip => flat 8-bit log image; apply a .cube
  in post to verify the gamma.
- G95 official video: 4K 30/25/24p @100Mbps (cropped), FHD 60p/50p/30p/25p,
  high-speed FHD sensor output 120/100/90/75/60/50fps, V-LogL 4:2:0 8-bit,
  HDMI 4:2:2 8-bit out, mic + headphone jacks, no recording time limit.

### LUT import: definitively NOT supported on G95
- LUMIX Lab LUT Transfer compatible models: DC-S5M2/S5M2X/G9M2/S9/GH7/S1RM2/
  S1M2/S1M2ES/L10 — **G95 not included** (Panasonic support matrix, 2026).
- Zero .cube/LUT-parser infrastructure in any of the 38 decoded components;
  only internal gamma keys (vlog_gamma, 709like). No LUT-library menu
  (that is a G9M2/S5II-era feature with its own .cube parser + Real-Time LUT).
- RAM injection cannot create a LUT library (no parser exists to feed).
- Theoretical residual path: reprogramming an existing style's tone curves in
  the live float region 0x058–0x05C ("custom look inside an existing slot") —
  unproven, low priority vs. the native workflow below.
- **Recommended workflow (zero mods): shoot V-LogL natively → apply .cube in
  post** (Luminar/LightCraft/DaVinci) — equivalent to the NX300M nxlut
  workflow, minus in-camera real-time LUT/view-assist (absent on this body).

### HEVC / mp4ed verdict + menu-template forensics (2026-12-14)
- **HEVC is hardware-walled on G95.** All three `mp4hevc` quality entries in the
  firmware dictionary are `4k_10bit` (30p/25p/24p @72Mbps). The G95's pipeline
  is 8-bit only — no 10-bit path exists to feed an HEVC encoder. No camera in
  the G95/G90/G91/GX9 generation ships HEVC video (Panasonic HEVC rec started
  with S1H/S5, 2019-2020 full-frame flagships). The `_RECMODE_MP4HEVC[IN]`
  API/settings strings are shared-codebase plumbing (same system across all
  Lumix models); on G95 it returns "not supported." Flipping the menu flag
  cannot create encoder config, rate-control tables, or a 10-bit pipeline.
- **`mp4ed` entries** (200/400Mbps ALL-Intra, C4K, 10-bit, a4k/a6k anamorphic
  variants) — same hardware wall, even higher throughput demands. Not
  deliverable.
- **Menu XML template forensics (postboot5):**
  - `menu_item_id_4kcrop` parent: `enable="yes"` HARDCODED in one template
    (0x33204), `enable="no"` in another (0x34560). Children (off/20/40) are
    `enable="%s"` runtime-gated. The 4K Crop item may already be visible or
    conditionally shown — owner menu-check needed.
  - `menu_item_id_videoformat_avchd/mp4/mp4ed/mov/mp4hevc`: all `enable="%s"`.
  - `menu_item_id_v_quality_*`: ~90 quality entries, all `enable="%s"`.
    No 120p/100p quality menu items exist anywhere.
  - `menu_item_id_ph_sty_hlg`: `enable="%s" option="%s"` — runtime-gated.
  - `menu_item_id_recmode_creative_ctrl/scene_guide/panorama`: all `enable="%s"`.
  - `menu_item_id_creative_movie_program_ae/aperture_ae/shutter_ae/manual_exposure`:
    all `enable="%s"`.
- **Capability source:** `\PRIVATE\MODELINF\MODELINF.DAT` on SD card (read by
  postboot2). The `enable="%s"` fields are filled at runtime from capability
  data queried via this file or internal capability tables. If MODELINF.DAT
  contains per-model feature flags, SD-side editing could theoretically enable
  gated features without RAM writes — but this is unverified and risky
  (could corrupt recording/metadata).
- **Firmware self-identifies as "G90"** (`<modelname>G90</modelname>` in
  product XML) — confirms G95/G90/G91 byte-identical firmware.
- **Camera USB state at time of checks:** not connected (no VID_04DA device).
  SD card not mounted as camera storage (G: = user data drive). Live probing
  and MODELINF.DAT inspection deferred to next camera session.

### Sensor-readout investigation — VERDICT (2026-12-14; "can 4K60 be unlocked?")
- G9/G95/GX9 share the SAME sensor part: 20.3MP Four Thirds Live MOS,
  Panasonic-manufactured, no OLPF (IR explicit: "the same 20.3-megapixel sensor
  as is found in the G9"; dpreview: "same (or very similar)").
- G95 4K30 mode = **1:1 central-window capture of a ~4100x2300 px region**
  (dpreview/R. Butler measurement) => 1.25x crop, no downsampling, deliberately
  LOW processing demand (good rolling shutter, no overheating).
- G9 4K = **full-width oversampled** readout up to 4K60/50p (highest processing
  demand; G9 caps 4K60/50p at 10 min, 30p at 29:59). G9 fw2.0 also added
  4K30/25/24 4:2:2 10-bit MOV + VFR — features the G95 never got (8-bit only).
- => The G95-vs-4K60 wall is **readout-mode + pipeline configuration, not
  sensor silicon**: the same sensor does full-width 4K60 in the G9. G95's
  imaging pipeline is a tier below the G9's (no 6K Photo; 4K Photo at G85
  level). A RAM menu-flag unlock CANNOT change sensor readout config or encoder
  throughput: `mp4ed/mov_60p_150mbps_4k` are shared-dictionary entries from the
  GH5/G9 codebase; with no full-width-4K60 readout config on this body, flipping
  the flag fails to start recording or produces corrupt output at best.
  **4K60 = Class B (processing/config-walled). Uncropped full-width 4K30 is the
  same class (1:1-window -> downsample-pipeline switch = config change).**
- Firmware forensics: sensor-mode tables are NOT in the readable rootfs.
  rootfs1/2 = BusyBox Linux 3.18.18 helper (dhcpcd, mt6630 MediaTek WiFi fw,
  SDIO/touchscreen/deflate .ko only — no camera/sensor drivers). Resolution-like
  literals in rootfs2 ("4096x2160/", "59.9%", "BIT420", "4_3840x%", "3744") are
  format-string fragments inside compressed regions, not structured tables
  (u32 WxH scan of the hot region: zero hits). Capture config lives in
  imaging-side binary data (program/postboot/APU sections) — no strings there;
  deep-disassembly payoff uncertain. System-level answer established above.

### Deliverable video modes — final tier list (2026-12-14)
- **Tier 0 — already owned (zero mods):** V-Log L (owner-confirmed in NORMAL
  mode 2026-12-14 ✓ — unlock chapter closed); all official MP4/AVCHD qualities
  (4K 30/25/24p@100, FHD 60/50/30/25p, HD 30/25p); HSV slow-motion (sensor
  120/100/90/75/60/50fps -> 120fps-class encode @20Mbps with stretched timing =
  4x slow-mo); 4K Photo + pre-burst; C1-C3 rec modes; unlimited rec time;
  HDMI 4:2:2 8-bit out.
- **Tier 1 — plausible RAM-unlock candidates (ALL still gated on 0x9c write
  proof + live-struct discovery; none promised), ranked by mechanical
  plausibility:**
  1. Real-time FHD 120p — `mp4_120p_40/80mbps` dictionary entries; the encoder
     already runs 120fps FHD (HSV proves the path); missing piece = normal-speed
     timestamped mode def + menu/capability wiring. Confidence: medium.
  2. HLG — `ph_sty_hlg` menu item + HLG rec names; gamma = pipeline curve
     swap. Stills: medium; video: low-medium.
  3. V-Gamut — wide-gamut metadata+gamma pairing. Confidence: medium
     (metadata-heavy).
  4. 4K Crop / Live-Crop-style item — `4kcrop_off/20/40` menu items exist;
     digital crop = cheap pipeline op. Owner menu-check first (may already be
     exposed). Confidence: medium.
  5. Anamorphic de-lock on shipped 4K (a4k strings; render-side feature).
     Confidence: low.
  6. LPCM audio (codec/muxer switch; body has mic+headphone). Confidence: low
     (LPCM-in-MP4 unusual).
  7. Hidden recmode items (creative_ctrl / scene_guide / panorama — enable="%s"
     gating; possibly model-hidden rather than hardware-hidden). Owner menu
     check reveals. Confidence: varies.
- **Tier 2 — hardware/config-walled (NOT deliverable):** 4K60 & 4K120 (readout
  config + pipeline + encoder); internal 10-bit 4:2:2/4:4:4 (8-bit pipeline);
  C4K48/60; 6K anamorphic (a6k); 150/200Mbps (encoder headroom); HEVC rec
  (mp4ed/mp4hevc — no 6K Photo => no HEVC encode path on this body).

### High-frame-rate mode census (2026-12-14, post-edit: 120p/100p question)
- postboot5 format dictionary contains **FHD 120p modes**: `mp4_120p_20mbps`
  (0x85280), `mp4_120p_40mbps` (0x852dc), `mp4_120p_80mbps` (0x8537e), plus
  `mp4_100p_40mbps` / `mp4_100p_80mbps`. No `_4k` suffix on ANY 100p/120p name.
- The G95's shipped HSV mode ("FHD, sensor output 120fps, 20Mbps") matches
  `mp4_120p_20mbps` exactly => 120fps FHD capture is a SHIPPING feature
  (Creative Video > High Speed), recorded as slow-motion files via stretched
  timestamps. postboot2 rec-metadata template carries `HighSpeedSet = %d` and
  `<VFRRatio VRFRState="constant">` XML — native VFR/HSV machinery in the
  rec pipeline.
- **4K-class ceiling in the dictionary = 60p** (`mp4ed_60p_150mbps_4k`,
  `mov_60p_150mbps_4k`) + `c48p` variants. fps tokens across ALL format names:
  24/25/30/50/60/100/120/c24/c48 — 100/120 exist ONLY as FHD. **No 4K 100p/120p
  mode is coded anywhere** => 4K120p is not unlockable (no mode definition to
  enable) and hardware-walled anyway (2019 sensor 4K readout = 30p-class,
  cropped; 4K120 needs ~8x 4K30 throughput).
- Open research candidates (require 0x9c proof + live-struct discovery):
  (a) real-time NORMAL-speed FHD 120p (names exist in shared dictionary; no
  G95 menu path — S&Q semantics on this generation are slow-motion only);
  (b) 4K 60p@150Mbps (dictionary has it; the same-era G9 does full-width 4K60,
  so the G95 cap may be firmware/processing rather than sensor — unknown which
  sensor readout mode G95 4K30-crop uses; empirical test needed).
- Zero-cost empirical check for (a): shoot HSV on G95, inspect file with
  MediaInfo (encoded fps + timing) to see what the shipped mode actually writes.
- Dictionary is SHARED across the Lumix family (10-bit MOV, C4K, a4k/a6k
  anamorphic, 200mbps modes belong to other models' capability tables); the
  G95 menu exposes only what its capability table selects.

### Video-mode matrix census (firmware >> shipped on G95)
- postboot5 format-name pool (link ~0x5434A38+): containers mp4 / mp4ed / mov /
  avchd / mp4hevc(HEVC); 4K 24/25/30p@100Mbps (SHIPPED), 4K 50/60p@150Mbps,
  C4K(c4k) 24/30/60p + C48p@150Mbps, anamorphic(a4k) 24/25/30/60/48p, a6k 30p.
- postboot2 name/metadata table (link 0x4FB4A04+): HLG, V-Gamut, LongGOP,
  Intra (ALL-I), 420_/422_/444_ chroma tags, LPCM, NonDrop, MONOCHROME_HC,
  VIVID/STANDARD/CINELIKE_D/L.MONOCHROME(_D)/NATURAL/PORTRAIT/SCENERY/FLAT/
  V-LogL/STILL + "LEICA/Panasonic Static Metadata" XML names; VFRRatio +
  AspectRatio XML builders; SplitRecTime/MaxSplitSize rec-size machinery.
- postboot5 gated menu items: videoformat_avchd/mp4/mp4ed/mov/mp4hevc
  (enable="%s"), 4kcrop off/20/40, recmode program_ae/ia/aperture_ae/shutter_ae/
  C1-C3/creative_movie/creative_ctrl/scene_guide/panorama, 4kphoto(+pre-burst),
  burst SH/H/M/L, ph_sty_hlg.
- **Class A (plausibly enable-able — algorithm/metadata switches, if the Venus
  pipeline supports them)**: anamorphic de-lock for shipped modes, HLG gamma,
  V-Gamut metadata, LPCM audio, HEVC containers (mp4ed/mp4hevc).
- **Class B (hardware-walled — 2019 sensor/encoder/Venus limits)**: 4K60
  (readout; G95 = cropped 4K30 vs GH5/G9 full-width 4K60), internal 10-bit
  4:2:2/4:4:4 (body is 8-bit 4:2:0; HDMI out is 4:2:2 8-bit only), C4K48/60p,
  6K a6k, likely 150Mbps & ALL-Intra (encoder/card-write headroom).
- Any Class A attempt still requires: 0x9c write proven on G95 + discovery of
  the LIVE video-mode structures (videoformat_*/recmode are separate menu
  trees from the ph_sty block => different structs; same reader-visibility
  problem applies).
- Lead (low confidence): postboot2 reads \PRIVATE\MODELINF\MODELINF.DAT from
  the SD card adjacent to the Static-Metadata XML strings — likely metadata
  stamping, not feature gating; but SD-side data would be editable without any
  firmware/RAM mod if it ever influences feature presentation. Caution:
  tampering could corrupt metadata/recording.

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

## PARKED — resume point (2026-12-15, session 20261213_212713_254a1739)
Owner parked the session here. Current state:
- VERDICTS SETTLED (see RESOLVED sections above): V-Log L native (owner-confirmed
  in normal mode); no LUT import on G95; 30-min limit moot (clip-split/thermal only);
  4K60/C4K/10-bit/HEVC hardware-walled; deliverable-modes tier list done.
- OPEN THREAD 1 — struct-visibility mystery: reader sees all-zero at 0x08A9C9F8
  region while menus render live. No MPU remap in bootloader; program.bin ThreadX
  boot unexplored. Low priority now (V-Log L premise false), research curiosity.
- OPEN THREAD 2 — APU LUT region 0x05800000-0x05C00000: real, referenced by
  apu_inst.bin (3 aligned pointers, e.g. 0x05B90020 with self-referencing LUT
  pattern) and hammered by program.bin at 0x05808800 (212 aligned refs). NOT in
  any module's flash/link space (postboot5 ends 0x05570000) => runtime RAM, no
  LOAD header to trace. Blockers: contents never captured (camera offline),
  format unknown, APU may overwrite per-frame, 0x9c write still unproven on G95.
  Next step when camera is available: detailed capture of 0x058-0x05C via
  service-USB probe, then float-analysis for tone-curve layout.
- OPEN THREAD 3 — video-mode gating (Class A candidates: anamorphic de-lock, HLG,
  V-Gamut, LPCM, HEVC containers): blocked on 0x9c write proof + locating live
  videoformat_* structs (separate menu trees from ph_sty; same reader-visibility
  problem). MODELINF.DAT on SD card identified as capability source — SD-side
  edit path unexplored (caution: tampering could corrupt recording).
- Tooling state: g95_usb_probe_windows.py has guarded --write pipeline
  (--expect-original required, dry-run, no retry). NEVER send 0x70/0x38.
- To resume: search session 20261213_212713_254a1739 for full context; repo
  git log for commit-by-commit findings.

## Thread-1 deep-dive (2026-12-22) — program.bin ThreadX boot + struct-visibility RESOLUTION

Goal: settle OPEN THREAD 1 (reader sees all-zero at 0x08A9C9F8 while menus render live)
by exploring program.bin's boot, and feed OPEN THREAD 3 (video-mode gating).

### What program.bin is
- ThreadX **SMP** kernel, version string @ 0x0479ACC0:
  "ThreadX SMP/Cortex-A7/RVDS Version G5.6.1.5.1 / v2.0rel2.6". Dual Cortex-A7.
- Entry trampoline @ 0x03E80000 (ARM): `ldr pc,[pc,#0x74]` -> 0x0434B748; reads
  MIDR (`mrc p15,#0,rX,c0,c0,#5`), masks `&3` = core id; sets per-mode stacks via
  `msr cpsr_c` (0x9f/0x93/0x92/0x91 = IRQ/SVC/ABT/UND w/ masks). Core 0 -> `cpsie i`
  -> 0x4339DF0; core 1 -> 0x0434B9D4 mailbox handshake (spin on DAT_0434AE6C,
  SendEvent/hasExclusiveAccess) -> 0x0433A184. Per-core tables indexed by MIDR&3.

### Module loader fully decoded — FUN_041db9e4 (the key find)
- Iterates a **module table @ 0x0466AD84** (16-byte records, referenced via the
  pointer word @ 0x041DBA78). Record = {flash_base, link_base, link_base, size}:
    pb1 flash 0x40000000 link 0x047F0000 size 0x440000
    pb2 flash 0x40440000 link 0x04C30000 size 0x740000
    pb3 flash 0x40B80000 link 0x05370000 size 0x020000
    pb4 flash 0x40BA0000 link 0x05390000 size 0x020000
    pb5 flash 0x40BC0000 link 0x053B0000 size 0x1C0000
  (contiguous on flash from 0x40000000; terminator record = all zeros.)
- FUN_0421fbe2 = SPI-flash sector reader (0xC0000000-based, 512-byte sectors,
  0x200 bounce buffer @ DAT_0421FE48, sector fn FUN_0421F5A4).
- Per module: verify 'LOAD' magic (DAT_041DBA7C = 0x44414F4C) at link_base, then
  **zero-fill BSS [w1,w2)** and **copy .data [w5,w6) -> w3**, then cache-maintain
  via FUN_04243F50(9) + FUN_0424285E().
- => **LOAD-header semantics CORRECTED**: w1 = BSS start, w2 = BSS/footprint end,
  w3 = .data RAM dest, w5/w6 = source link range. (Prior note's "w1=dest_end" was
  wrong; w1 is the BSS start / data-end.)

### Struct is postboot5 BSS (resolves the zero-read)
- postboot5 LOAD header: w1=0x089B89AC (BSS start), w2=0x08AB2100 (BSS end),
  w3=0x089B4000 (.data dest), w5/w6=[0x05435F7C,0x0543A928) (.data src, size 0x49AC
  — matches the copy-table record exactly).
- **Menu-state struct 0x08A9C9F8 and V-LogL enable field 0x08A9CB4C are BOTH inside
  postboot5's BSS [0x089B89AC, 0x08AB2100)** (~997 KiB). The module loader
  zero-fills this whole range at boot. So the reader seeing zeros is exactly the
  boot-time zero-filled BSS state.

### NO address remap exists — hypothesis (b) is DEAD
- Boot loaders (zboot, loader1/2/3): full disasm shows only SCTLR(c1) cache/
  alignment/V-vector bit fiddles (`bic #1` clears M=MMU-off early; `orr #0x1000`,
  `orr #5`, ACTLR c1,c0,1) and c7 cache ops. **ZERO writes to c2 (TTBR0/1)** — so
  the MMU is never given page tables; no translation is possible.
- program.bin (Ghidra function-bounded sweep, 20597 funcs / 3.0 MB): **zero writes
  to c1/c2/c3/c5/c6/c9/c10/c13**. Only CP15 activity = MIDR reads (c0,c0,5 for SMP
  core id) + genuine cache-maintenance loops @ 0x0434AF10-B130 (DCCIMVAC/DCCSW
  clean-by-MVA stepping 0x40=cache line, ICIALLU, DSB/ISB).
- postboot5 / postboot2: **zero CP15 instructions at all**.
- PITFALL (recorded so we don't repeat it): a naive per-word ARM scan of program.bin
  reports phantom "SCTLR writes" (e.g. 0x03F9BB74) — but that region is **Thumb**
  code (decodes cleanly as push.w/movw prologue); ARM-mode misdecode of Thumb bytes.
  program.bin is MIXED ARM/Thumb. Always bound sweeps to Ghidra function ranges and
  verify context. Tool: `tools/g95_cp15_audit.py` (function-bounded = reliable;
  per-word = heuristic, must cross-check).
- => CPU runs a **flat physical map**; the service-USB reader and the CPU see the same
  address space. There is no section-granular remap hiding 0x08A00000-0x08AFFFFF.
  OPEN THREAD 1 hypothesis (b) is refuted.

### What still explains the zero-read (both viable; need camera to separate)
- (a) **Service-mode force-enable**: gated menu items are enabled by the service build
  regardless of the struct; the struct simply stays at its boot zero-fill. (Consistent
  with V-Log L being native — nothing to unlock.)
- (c) **Cache coherency**: runtime menu-state writes land in write-back cache and are
  never cleaned, so the non-coherent DMA reader sees the stale boot-time zeros. The
  .data region (0x089B4000) IS visible/live because the loader explicitly cache-cleans
  it after copying; the BSS struct region may not be cleaned on runtime writes.
- Discriminating test (READ-ONLY, when camera available): capture 0x08A9C000, then
  force cache pressure / a clean (e.g. heavy burst shooting or 4K recording to evict +
  write back lines), then re-capture. Non-zero appearing => (c) cache coherency.
  Staying zero => (a) service force-enable / struct genuinely unused on this path.
  Also: read the struct with liveview running vs paused (the .data counters changed
  only while liveview ran — same visibility logic may apply).

### Thread-3 implication
- Same "no remap" result applies to videoformat_* structs: they live at fixed physical
  addresses the reader CAN see. If they read zero, it is the cache-coherency /
  force-enable situation above, not a hidden mapping. The MODELINF.DAT SD-card
  capability path remains the separate unexplored option for gating.

### Tooling added this session
- `tools/ghidra/G95BootProbe.java` — headless boot probe (CP15 census, entry-area
  decompile, table/string consumers, 0x08-window immediate scan, threadx name search).
- `tools/g95_cp15_audit.py` — CP15/MMU-MPU remap audit (function-bounded + per-word).
- Runners on E:: run-ghidra-bootprobe.cmd, run-ghidra-dlist2.cmd.

## Thread-1 RESOLVED + signature key hardware-verified (2026-12-23 live session)

Camera in service mode (DISPLAY + AF/AE LOCK at power-on), USB 04DA:2370 WinUSB,
owner present. ALL operations strictly read-only (staged wrapper `g95_sig_probe_session.py`
drives the probe tool's --capture only; write path unreachable by construction).

### Phase A — update-signature trust anchor LIVE-readable (hardware-proven)
- The Panasonic ECDSA P-256 public key blob (program.bin file 0x7EB8F6 / link
  0x0466B8F6, sha256 0a2af073...) read back **byte-identical from the live camera
  through all three address forms**: 0x0466B800 (flat link), 0x8466B800 (GX80-style
  0x80000000 alias), 0x9466B800 (runtime base 0x93E80000 + 0x7EB800).
- Profile struct fields confirmed live: length +0x18C = 0x40, key pointer +0x190 =
  0x0466B8F6 (flat form — no runtime relocation of .data pointers, consistent with
  the RAM-capture diff analysis).
- Updater .data profile-pointer slot (0x0401AF88) reads back 0x0466B938 in all
  three forms.
- => The whole trust-anchor neighbourhood (key, profile, updater slot) is exposed
  through the service interface. Read-reachability PROVEN on hardware. The 0x9c
  WRITE reachability remains unproven; any key-swap/flash attempt is a separate
  owner decision (docs/update-signature-analysis.md, safety boundary section).

### Phase B — struct zero-read is GENUINE; Thread-1 CLOSED
- Session sequence (owner): fresh service-mode boot (camera had dropped out of
  service mode once; power-cycle + re-entry), USB unplugged for menu work, photo
  style toggled 2-3x in the menu, 10+ burst frames (cache pressure), USB replugged.
  NOTE: with service USB connected the G95 screen shows only the connectivity icon
  (menu inaccessible); unplugging USB restores the camera UI — menu writes work
  without USB, reads need it back.
- Struct region 0x08A9C000-0x08A9E000: **ALL ZERO before AND after** the menu
  writes + burst pressure (0/8 non-zero blocks both captures; zero differing bytes).
- Positive control (liveness, `tools/g95_liveness_control.py`): two captures of
  0x089B0000-0x089C0000, 15 s apart — same 32/64 non-zero block pattern as
  Dec-14, and the two liveview counter words CHANGED between captures
  (0x089B8658: 0x01->0x03; 0x089B87D0: 0x07->0x05; only those 2 bytes differed
  in 64 KiB). The service reader sees live CPU writes in the 0x08 region in
  real time.
- => Hypothesis (c) cache coherency is DEAD (reader is write-coherent).
  **Hypothesis (a) CONFIRMED: service mode force-enables gated menu items; the
  menu-state struct is simply never written on the service-mode path.**
  Thread-1 (the struct-visibility mystery) is CLOSED: the reads were never stale
  (no remap — 2026-12-22; coherent — today). The 0x08A9CB4C "V-LogL enable"
  field mapping stays unverified but is moot (V-Log L native).

### Thread-3 implication (updated)
- If the videoformat_* structs behave the same (never written / force-enabled in
  service mode), normal-mode gating CANNOT be observed via the service reader —
  the service interface only exists in service mode, and RAM resets at power-off.
  Offline analysis of the gating logic (Class A candidates in analysis-notes)
  remains the primary tool; live testing of candidate flags would require the
  persistent (flash) route — owner decision.

### Session artifacts
- Verdicts: captures/sig-probe-verdict-20261223T182123Z.json (Phase A),
  sig-probe-verdict-20261223T184239Z.json (Phase B).
- Captures: 20261223T1820xxZ x6 (Phase A windows), 182250Z (B before),
  184233Z (B after), 184432Z + 184454Z (liveness control).
- Tools: g95_sig_probe_session.py (Phases A/B + --analyze), g95_liveness_control.py.
- Commits: c46add6 (signature analysis), 7bea07b (wrapper), fe277b3 (Phase A
  hardware results), + this session's commit.

## MODELINF.DAT investigated — NOT a feature-gating table (2026-12-23, offline RE)

Question (Tier-0 SD path): does the SD-card `\PRIVATE\MODELINF\MODELINF.DAT`
carry per-model feature flags that gate video formats (i.e. could SD-side editing
unlock features without RAM writes / flashing)?

Method: imported postboot2.bin into Ghidra (g95link, link base 0x04C30000,
auto-analysis 173 s), mapped every reference to the MODELINF path strings, and
decompiled the consumers (FUN_04da4500, FUN_04c37086, FUN_04c36f6c, FUN_04cc61b0,
FUN_04dd13d4).

Finding — **MODELINF.DAT is a 48-byte model-IDENTIFICATION record, not a capability
table.** FUN_04da4500 *writes* it during card init/prep:
```
+0x00 : "MODEL_INFO" magic (16 bytes)
+0x10 : model-name string   (from the camera's internal model table)
+0x20 : version/region string
= 0x30 (48) bytes total, written via FUN_04dd0e0c(..., 0x30, ...)
```
The readers only validate existence + full-length read, they do not parse feature
flags:
- FUN_04c36f6c: counts how many of `\PRIVATE`, `\PRIVATE\MODELINF`,
  `MODELINF.DAT` exist; returns 0x27 if < 3 (card-prep check).
- FUN_04c37086: opens MODELINF.DAT, reads 0x30 bytes, requires the full 48
  (else error 9) — existence/size validation only.
- FUN_04cc61b0: card file-op handler that touches MODELINF.DAT with mode flags
  (model-match / card-compat branching), not a feature decode.

**Conclusion: 48 bytes cannot hold ~90 video-quality + format flags. The SD-side
MODELINF.DAT-editing unlock path is a DEAD END.** The postboot5 menu `enable="%s"`
gating is fed from **internal firmware capability tables**, not from the SD card.
(Speculative aside: FUN_04cc61b0 branches on the model name read from the file, so
faking the model string *might* nudge model-match logic — but the name is stamped
from internal identity and almost certainly cross-checked; not pursued, and not a
reliable unlock.)

Implication for "NOVA features on the G95": the only safe, actionable delivery of
NOVA-style film looks TODAY is the **post-side LUT workflow** (296 validated .cube
films + the 4 specialty .dtstyle stocks, wired for Luminar Neo / darktable /
Resolve — see `E:\Hermes\lumix-g95-research\assets\README-film-luts.md`). Any
IN-CAMERA unlock of gated features requires the **foothold route** (Tier 1/2:
prove the 0x9c write, then persistent flash modification) — owner decision +
camera, or it is hardware-walled (Class B). There is no third, safe camera-side
path via the SD card.

Open next step (if pursued): trace what populates postboot5's `enable="%s"`
capability flags (internal table location + whether it is RAM-visible), to know
exactly which Class-A items a proven 0x9c write could flip.

## GATE 0 PASSED — 0x9c write ACCEPTED on G95 hardware (2026-12-23, live session)

Owner authorized the NOVA-foothold route ("fine going with the risky route"). The
first gated step — proving the G95 service interface accepts `0x9c` RAM writes at
all — **PASSED** on live hardware:

- **Method:** `tools/g95_write_test.py` (Gate-0 harness) orchestrates the proven
  guard pipeline in `g95_usb_probe_windows.py`: read-only probe -> dry-run (guard
  validation, nothing sent) -> confirm -> real SAME-VALUE write -> readback verdict.
  Target `0x08A9C000` = postboot5 menu-state BSS, reads all-zero, proven dormant in
  service mode (Thread-1). Writing `0000` over `0000` = a value no-op (zero state
  change), so this tests the write MECHANISM without altering anything.
- **Result:** camera returned the exact success ACK `0800ff01000000000000000000000000`
  (session log `write_ack`, capture `20261223T214642Z-write`). Readback `0000`, block
  diff empty, control word STABLE before/after. **The G95 accepts 0x9c RAM writes.**
  The write primitive is now hardware-proven on the G95 (previously only GX9-proven).
- **Verification bug found + fixed:** the tool's `block_unchanged_except_target`
  used `changed == [offset, offset+1]`, which assumes the write CHANGES the target
  bytes. A same-value write changes nothing (`changed == []`), so it false-negative'd
  every same-value write (`ok:false`). Fixed to a subset check
  `set(changed) <= {offset, offset+1}` — correct for same-value AND changed-value
  writes, still fails on collateral corruption. Commit `f722ee2`.

**Honest caveat — what Gate 0 does NOT prove:** a same-value write cannot confirm
the write LANDED at the exact address. The ACK proves the mechanism accepted the
write; it does not prove `0x9c`-address `0x08A9C000` maps to the same RAM the `0x5c`
reader sees at `0x08A9C000` (the GX9-proven write used the `0x80000000+` alias form).
**Address mapping is verified only by the first DIFFERENT-value write + readback** —
i.e. during the actual key swap. So Gate 0 = "the door is unlocked"; Gate 1's first
real write = "the key actually turns the lock at the right address."

**Route status after Gate 0:**
- Gate 0 (write primitive) — **PASSED**.
- Gate 1 (key-swap infra: ECDSA project key + UPD re-signer + RAM key swap) — next.
  The key-swap write CHANGES A REAL VALUE (Panasonic's signature key at
  `0x0466B8F6`/file `0x7EB8F6`), which is the true point of no return for the
  camera's update trust. Requires explicit owner sign-off + a tested restore path.
- Gate 2 (feature payload: Route A SD-loader vs Route B custom firmware) — TBD.
- Gate 3 (flash sequence + tested restore-to-stock package) — TBD.

## Thread-2 investigation (2026-12-23) — APU float region as a 3D-LUT stage: UNRESOLVED, capture tool prepped

**Owner correction (accepted):** I had dismissed in-camera film simulation because
the G95 has "no .cube parser." That was the wrong test. NOVA added film sim to a
GX80 that *also* had no user-facing LUT function — it **injected** its own parser
(`cube.c`) and drove the GX80's **hardware 3D-LUT stage** (9×9×9 YCbCr, colour
stage) via register-image hooks. So "no parser" is not a blocker; the real question
is: **does the G95 image pipeline have a programmable hardware 3D-LUT stage** that
injected code could feed?

**Offline findings on the candidate region `0x05800000–0x05C00000`:**
- It IS referenced — by program.bin (image pipeline) and apu_inst — so not dead air.
- BUT the evidence is **ambiguous**, and I corrected an overstatement in the 2026-12-15
  PARKED notes: they claimed "212 aligned refs at 0x05808800"; a fresh scan finds
  **36** exact refs there, and the references do **not** form a clean LUT table
  (apu_inst's 3 in-range pointers sit in high-entropy data; program.bin's ~1168
  in-range words never cluster into a table — largest contiguous run = 8).
- **No** 3D-LUT / colour-matrix / YCbCr strings in any component (weak-either-way:
  hardware LUTs are often stringless).
- The region is **runtime RAM, never captured** (camera offline through this whole
  investigation), format unknown. The APU is labelled an **audio DSP**, so it could
  be audio float scratch — though program.bin touching it cuts the other way.

**Verdict: UNRESOLVED.** Not impossible (owner is right), not confirmed. Firmware
statics alone cannot settle it; the region's live contents were never observed.

**Prepped: `tools/g95_thread2_probe.py`** (READ-ONLY; camera offline so staged).
- `--capture`: 8 KiB windows around every referenced address (0x05800000 base +
  0x05808800 + 0x05840000/0x05aa0000/0x05b80000 program clusters; 0x05a10020/
  0x05b90020/0x05bd0014 apu_inst pointers), captured in 2 passes ~4 s apart for a
  **stability test**; `--full` for the whole 4 MiB. Reads via the proven
  `--capture` (0x5c) path. Never writes.
- `--analyze`: float-exponent concentration, monotonic-run (tone-curve), zero
  fraction, byte entropy, cross-pass stability → per-window verdict + roll-up
  (FLOAT DATA / MONOTONIC CURVE / VOLATILE / UNUSED / INCONCLUSIVE).
- `--selftest`: **PASSES** — analyzer discriminates synthetic 9×9×9 LUT, gamma tone
  curve, random scratch, all-zero RAM, and volatile buffers correctly.

**Resolution path (next camera session):** `--capture` then `--analyze`.
- If FLOAT DATA / grid / curve → in-camera film simulation is **plausible**; next
  would be mapping the grid layout (NOVA's `cube2gx3.py` least-squares-fits films
  to the camera's LUT grid), then a guarded write experiment = separate owner call.
- If VOLATILE / UNUSED / not-float → Thread 2 **closes**; film looks stay post-side
  (the delivered 296-.cube workflow).

### Thread-2 CAPTURE RESULTS (2026-12-24, live camera session)

Ran `g95_thread2_probe.py --capture` (8 windows × 2 passes, READ-ONLY) +
`--analyze` on the live G95 (service mode). Capture dir:
`E:\Hermes\lumix-g95-research\captures\thread2\20261224T013802Z`.

**Findings:**
- Region is **real, stable, distinct**: every window non-zero (zero_frac ≈ 0),
  100% identical across both passes (NOT per-frame scratch), and a cross-window
  check confirms the 8 windows are genuinely different data (NOT the 4 MB-stride
  aliasing artifact). So it is not dead/empty RAM.
- **6 of 8 windows are float-ish** (plausible-float 88–93%, entropy 6.7–6.9) — but
  the float **values cluster in 2–32** (positive, bell-shaped, peak 16–32). That is
  **not** the [0,1] or 0–255 range of a normalised colour 3D-LUT, and entropy
  6.7–6.9 is too high for a smooth LUT (a synthetic 9×9×9 scores 4.09). No grid
  structure confirmed.
- **2 windows** (`0x05800000` base, `0x05808800`) are **integer** data
  (plausible-float 6–8%).
- The three **apu_inst** pointers land in float windows — and the APU is an
  **audio DSP**.

**Verdict: the region is real float/coeff data, but NOT a confirmed colour 3D-LUT
stage.** Values (2–32), entropy, and the audio-DSP references point to processing
coefficients / audio float buffers, not an image colour LUT. The analyzer's
"LUT candidate" flag was technically true (it IS float data) but over-optimistic on
the "LUT" part. **In-camera film simulation via this region: NOT confirmed;
evidence leans negative.**

**Key nuance for "replicate NOVA on the G95":** NOVA's GX80 film sim drove a
hardware 3D LUT **in the colour stage** (image pipeline, 9×9×9 YCbCr) — NOT an
audio region. Thread 2 examined the **APU** float region. If the G95 has a
NOVA-style colour LUT at all, it would be in the **Venus / image pipeline**, which
Thread 2 did not examine. So this negative result rules out "the APU region is the
LUT," but does NOT rule out a colour-stage LUT elsewhere in the G95 pipeline.

## Colour-pipeline + NOVA-mechanism RE (2026-12-24)

**NOVA film-sim mechanism — now SOURCE-VERIFIED** (github.com/frxncyyy/nova,
`developer/src/lut3d.c` + `lut3d.h`, header "Pass nightLUT, 19 Nov 2026"):
- The GX80 IP (image-processor) has a **hardware 3D-LUT**: register-image section
  `+0x14e4` holds **729 nodes = 9×9×9, YCbCr, 6-bit/channel (0–63)**, packed as
  1458 u16 across 8 sub-lattices.
- LUT **mode** field (`+0x08`): `0`=off, `1–0x4d`=**ROM tables** (Panasonic's own
  photo-style / Creative-Control looks), **`7`=custom** (nodes read from the section).
- Firmware rebuilds the ~3 KB (`0x210c`) IP **register image every frame** (builder
  `0x1592c6`) and pushes it to hardware (hook `0xf7024`). **Mode 7 is never exposed
  to the user.**
- NOVA hooks the per-frame push → writes film nodes into the custom section, sets
  mode=7 + a custom signature ("3L" magic `0x4c33`) → the hardware applies the look
  live.  RAM-only; pull card = stock. Sibling sections in the same image: tone curve
  `0x5c`, chroma `0x800`, WB gains `+0x10/+0x2e/+0x44`.
- **Key takeaway:** NOVA never added a LUT feature — it drove an existing-but-hidden
  hardware LUT engine. "No user LUT menu" was never the blocker.

**G95 colour-pipeline RE (offline string/structure search, all decoded components):**
- **G95 HAS native film-style colour modes.** postboot2 video-metadata table
  (`0x384030–0x384ae4`): `FILMLIKE_1/2/3`, `CINELIKE_D/V`, `V-LogL`, `V-Gamut`, +
  photo styles `VIVID/NATURAL/MONOCHROME(+HC/HC+/L.)/STANDARD/PORTRAIT/SCENERY/FLAT`.
  program.bin key/dial map (`0x8f63b2`): `KEY_FILM`, `MODE_DIAL_CREATIVE_CONTROL`.
  → the G95 colour stage does apply film/cine-style looks.
- **No 3D-LUT import.** Every "LUT" hit = `Reso*lut*ion` (postboot) or binary noise
  (rootfs2). Confirms the G95 is not a LUMIX Lab LUT model.
- **APU lead CLOSED.** `0x058–0x05C` = `audio_venus_extif` (audio DSP). Thread-2's
  float region (values 2–32) = audio processing data, not a colour LUT.
- **Hardware 3D-LUT + register-image push NOT confirmed offline.** The colour pipeline
  is stringless Venus-engine hardware; the G95's equivalent of the GX80 mode-7 slot
  can't be proven from strings — it needs disassembly-level RE or hardware docs.

**Assessment + next steps:** the G95 has the colour-stage raw material (film-like
modes) and is the same Venus family as the LUT-capable S9/G9M2 → a hardware 3D-LUT
is *plausible* but *unconfirmed*. Decisive paths: (1) deep RE of program.bin's colour
pipeline (Venus register accesses / register-image builder) — hard, stringless, no
docs, uncertain payoff; (2) cross-model compare vs S9/G9M2 firmware (needs that
firmware + its per-model AES key — the G95 key does not transfer). The foothold
(Gate-1 key-swap) remains a prerequisite for any camera-side injection.

## G95 Style/Look System Map (2026-12-24)

From the postboot5 menu inventory (860 `menu_item_id_*` ids) + the `Color_mode`
structure (postboot5 @0x7a472 / @0x7a64f):

**Every style is a `Color_mode` record:**
`Color_mode[IN/OUT]: type=%d, contrast=%d, sharpness=%d, saturation=%d, noise_reduction=%d, color=%d, chroma_phase=%d, grain=%d, grain[fromApp]=%d`
→ `type` = style/base id; **7 adjustment axes** = contrast, sharpness, saturation,
noise_reduction, color, chroma_phase, grain.

**Catalog:**
- **13 fixed photo styles** (`ph_sty_*`): Standard, Vivid, Natural, Portrait, Scenery,
  B&W, L.BW, L.BW_D, 709-like, CineLike_D, CineLike_V, HLG, V-Log L.
- **4 user custom slots** (`ph_sty_custom1..4`) + `ph_sty_custom_detail` — user-
  configurable via the 7 Color_mode axes.
- **~22 Creative-Control filters** (`filter_set_*`, fixed): NoEffect, Pop, Retro,
  High/Low Key, Sepia, Monochrome, Cross Process, Toy Photo, Diorama, Soft Focus,
  Old Days, Toy Pop, Fantasy, Sunshine, Dynamic/Silky/Rough Monochrome, Impressive
  Art, High Dynamic, Cross Filter, One Point Color, Bleach Bypass (+ `crtv_ctrl_*`).
- **WB presets**: Color Temp 1–4, White Set 1–4 (user-settable).

**Configurability verdict:**
- Custom1–4 = real in-camera custom looks, but a **7-axis parameter model** (tune
  contrast/sharpness/sat/NR/color/chroma_phase/grain — `grain` + `chroma_phase` even
  give film grain + hue shift). NOT an arbitrary colour transform.
- Built-in styles/filters = **fixed firmware enum**; no new style ids or filters via
  the menu; no file/LUT import (not a LUMIX Lab model).
- **Extending** the system (more slots, new styles, LUT-driven looks) = firmware mod
  (extend the Color_mode enum + style table + pipeline) — the same hard RE + risky
  foothold as the NOVA film-sim question.

**Key insight for the NOVA port:** the G95's native style system is a **7-axis
Color_mode parameter model** — a *different mechanism* from NOVA's GX80 **729-node
hardware 3D-LUT**. Custom slots are good for tuning, not arbitrary film emulation;
NOVA-style looks need a LUT mechanism, and whether the G95 has a writable hardware
3D-LUT is still the open colour-pipeline question above. "Adding styles" and "film
sim" are related but distinct: parameters ≠ LUT.