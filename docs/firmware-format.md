# G95 firmware format — verified findings

All data verified against the official `G95__V12.bin` (103,067,136 bytes,
SHA-256 `b9a1511d72765dcd7c31f964802a99b8e8e2d86ff6a333762af46b541d8f572c`).
The G90/G91/G95 images are **byte-identical** (only the ZIP wrappers differ).

## UPD container

| Field | File offset | Verified value |
|---|---|---|
| Magic | `0x000` | `UPD\0` ✓ |
| Outer CRC32 | `0x040` | LE CRC32 over `[0x200, EOF)` ✓ |
| Inner marker | `0x200` | `panasonic` ✓ |
| ECDSA P-256 signature | `0x220` | 64 bytes (blocks modified firmware) |
| Repeated header | `0x2A0` | — |
| Component count | `0x2E8` | **38** |
| Component directory | `0x2EC` | 38 × 0x5C-byte records |
| First payload | `0x1200` | contiguous through EOF |

## Component record (0x5C bytes, all LE)

| Record offset | Size | Meaning |
|---|---|---|
| `0x00` | 12 | NUL-padded component name |
| `0x0C` | 4 | stored offset, relative to `0x200` |
| `0x10` | 4 | length (stored = plaintext) |
| `0x14` | 4 | destination/logical field (not a proven CPU address) |
| `0x18` | 4 | flags: `2` = clear, `3` = encrypted |
| `0x1C` | 32 | **SHA-256 of the plaintext component** (the key oracle) |
| `0x3C` | 16 | AES-CBC IV (per component) |

## The 38 components

| # | Name | Size | Enc | Meaning |
|---|---|---:|---|---|
| 0 | loader1 | 4,096 | ✔ | boot chain |
| 1 | loader2 | 32,768 | ✔ | |
| 2 | loader3 | 40,960 | ✔ | |
| 3 | program | 9,895,936 | ✔ | **main ARM system** (ThreadX, like the GX9) |
| 4 | storage | 0 | — | empty (SHA-256 = the empty-string hash ✓) |
| 5–9 | postboot1–5 | 4.5–7.6 MB | ✔ | auxiliary images |
| 10 | dram_sleep | 6,144 | ✔ | suspend image |
| 11–16 | eep_ow_a/b, eep_adj, eep_fix, eep_act_a/b | 2–128 KB | ✔ | calibration |
| 17 | history | 262,144 | — | blank |
| 18 | music | 3.5 MB | ✔ | startup sounds |
| 19 | osdover | 9.3 MB | ✔ | OSD overlay graphics |
| 20 | osddata | 9.7 MB | ✔ | OSD data |
| 21 | fileinfo | 917,504 | — | blank |
| 22 | ninsho_db | 655,360 | — | blank (authentication DB slot) |
| 23 | koutei_kao | 114,688 | ✔ | |
| 24 | avchd_info | 16,384 | — | blank |
| 25–28 | eep_net_a/b, wifi_info, nfc_info | 128 KB each | — | blank |
| 29 | zboot | 2,048 | ✔ | Linux boot |
| 30 | dtb | 4,096 | ✔ | **Linux device tree** |
| 31 | zimage | 2,621,440 | ✔ | **Linux kernel** |
| 32 | rootfs1 | 4,194,304 | ✔ | **Linux rootfs (part 1)** |
| 33 | rootfs2 | 12,582,912 | ✔ | **Linux rootfs (part 2)** |
| 34 | apu_boot | 262,144 | ✔ | audio DSP boot |
| 35 | apu_inst | 11,264 | ✔ | audio DSP instructions |
| 36 | usbcharge | 131,072 | ✔ | USB charging logic |
| 37 | focus_selec | 33,554,432 | ✔ | **AF system** (largest component) |

All 8 clear components are factory-blank (`0x00`/`0xFF`) — nothing useful
without the key. The 29 encrypted components use **5-round AES-128-CBC**
(truncated key schedule) with per-component IVs, exactly the G9/GX9 scheme.

## Key status

- G9 key (`e30b70e1…`): **does not decode** the G95
- GM1/GM5 key (`350481b5…`): **does not decode** the G95
- Conclusion: per-model key, as the community's porting guide warns —
  recovery requires a service-USB capture from a real camera
  ([key-recovery.md](key-recovery.md))

## Architecture (inferred from the component map, GX9-parallel)

Main system = **ThreadX on Cortex-A7** + embedded **Linux** (zimage/rootfs/dtb)
+ audio DSP (apu_*) + focus coprocessor (focus_selec). The GX9 — the G95's
closest documented sibling — was confirmed to run
"ThreadX SMP/Cortex-A7/RVDS Version G5.6.1.5.1"; the same generation is
expected in the G95.
