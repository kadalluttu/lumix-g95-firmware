# G95 key recovery — the GX9 method

The G95's firmware uses a per-model key (verified: the G9's and GM1/GM5's
keys don't decode it). The community's proven recovery path, demonstrated
on the GX9, needs **the physical camera** and about 30 minutes.

## Step 0 — what you need

- A Lumix G95/G90/G91 on firmware 1.2 (any of the three — same image)
- USB cable, a Linux host
- The G95's official update (for the SHA-256 targets, already mapped by
  `tools/analyze_g95.py`)

## Step 1 — enter service mode

The G9's documented combo is: **Playback + AF/AE LOCK + Power ON**.
Panasonic bodies of this generation use similar service entries — the G95
combo needs confirming. Known symptoms of service mode: none visible
("Temporary Service Mode"), possibly a warning icon after further steps.
See flickering-star's `docs/porting-to-other-models.md` and the GM1/GM5
service-USB documentation for how to identify the right state.

## Step 2 — the service USB interface

Expected: vendor ID `04da` (Panasonic), the vendor service interface
(likely `04da:2370`, class `ff/a0/b0`, bulk OUT `01` / bulk IN `82` /
interrupt IN `83`). Normal PTP/MTP storage mode is a **different**
interface — don't probe it.

The maintenance transaction (from the GM1/GM5 protocol, verified by the
community):

1. Prepare OUT with vendor setup bytes `4000000000000000`, then send the
   request
2. Prepare IN with `4000000001000000`, read the one-byte response type
3. Prepare IN again, read the full frame **including** its type byte
4. Validate length, sequence/complement, status, checksum, terminator —
   **stop on error, never auto-retry writes**

Read operations: `38` (fixed-area word read — establish a known control),
`70` (program-relative), `5c` (absolute interval read; 1,030-byte class-one
frames, host limit 1,024 bytes per read).

## Step 3 — capture the main program

The `program` component is 9,895,936 bytes. Read it out via absolute
interval reads over the service interface (the GX9 capture took five
logged sessions). Save every USB exchange; revalidate with known controls
before and after each chunk (the community tooling —
`gm1_capture_verify.py` in flickering-star — parses and validates frames).

## Step 4 — scan for the key

The release-level 16-byte AES key lives in the main program (G9: file
offset `0x009C8F10`; GX9: image offset `0x8d0284` — per-model). Scan every
16-byte window of the capture as a candidate key: a real key **decrypts
components to their directory SHA-256 values** — test the smallest
encrypted component first (`eep_act_a`, 2048 bytes), then confirm against
`dtb`/`zimage`/`rootfs1`. One positive decode = the key.

## Step 5 — verify + decode all

With the key confirmed, `tools/try_keys.py` logic applies: every one of the
29 encrypted components must match its plaintext SHA-256. From there the
G9 playbook applies: Ghidra analysis, QEMU emulation, and the RAM-unlock
port (service-mode USB injection via the V-Log L activation trigger).

## G95 RAM-map evidence (Panasonic's published Linux source)

Panasonic's OSS distribution for **DC-G90/G91/G95/G99** (and FZ1000II /
TZ95 / ZS80 / G100 / S5) ships the camera's own Linux 3.18.18 source:
`https://ospo.panasonic.com/oss/source/dsc/DC-FZ1K2/linux-3.18.18.tar.gz`
(SHA-256 `3c4777982308bfd9c9b3929a75c9dd3a78a74f5401b110f88e6a14c89deb234e`).
`arch/arm/boot/dts/pvc02v-dsc.dts` declares:

- Linux `memory@90200000`, 47 MB → `0x90200000..0x93100000`
- `slram0` at `0x93100000` (+4 MB), `slram1` at `0x93500000` (+9 MB) —
  RAM-backed MTD devices (the rootfs images), ending at `0x93E00000`
- UART at `0x7f052000`; the platform is `mach-pvc` (same family the GX9
  investigation used for its initial address)

On the GX9, the analogous layout (SquashFS images ending `0x83E00000`,
page tables at `0x83E70000`) put the ThreadX main program at
`0x83E80000..0x847F0000` — exactly the update's 9,895,936-byte program
extent. The G95's program component is the **same 9,895,936 bytes**, giving
the working hypothesis **program base `0x93E80000`** (GX9 map +0x10000000).
This is a hypothesis to verify by bounded probe — never an assumption.

## Session runbook (Windows, camera attached)

Tooling: `tools/g95_usb_probe_windows.py` (read-only: `0x35` word reads and
`0x5c` 1 KiB block reads only — `0x70` is deliberately absent because it
timed out and froze the owner's GX9; `0x38` returned GX9 error frames).
Pinned libusb 1.0.30 DLL at
`%LOCALAPPDATA%\Temp\lumix-g95-research\libusb-1.0.dll`
(SHA-256 `7cbf37e7…1569f7`).

1. **Service mode** — candidate combos, in order: G9-style
   **Playback + AF/AE LOCK + Power ON**; GM-style Playback + Q.Menu + UP +
   Power ON; GH2-style DISPLAY + AF/AE LOCK + Power ON. Expect no visible
   change. Check with `--identify`: success = one `04da:2370` `ff/a0/b0`
   device (NOT the normal PTP/storage interface).
2. **WinUSB** — elevated `driver\install-g95-winusb.ps1` (UAC; one-time).
3. **Control** — `--control`: three `0x35` word reads must return one
   stable value (the G95's known control; the GX9's was `f2b0`).
4. **Probe** — `--probe 0x90200000 0x93100000 0x93500000 0x93E80000`:
   one 1 KiB read each. DTS-declared addresses first, program-base
   hypothesis last. A class-8 error frame is a clean negative — stop, never
   auto-retry. If the camera freezes (GX9 did this on a bad address):
   power-cycle, re-enter service mode, resume.
5. **Capture** — `--capture-program 0x93E80000 G95__V12.bin`: reads exactly
   the program extent, revalidating the control word every 256 KiB, and
   verifies the capture SHA-256 against the program component's directory
   plaintext SHA-256 — a match proves the correct region without the key.
6. **Scan** — `python3 tools/scan_key.py G95__V12.bin <capture>\memory.bin`
   (~47 min unattended) → the key → `tools/try_keys.py G95__V12.bin --key …`
   to decode and verify all 29 encrypted components.

## Safety rules (from the community porting guide)

- Read-only first: establish word reads and known controls **before** any
  write
- Never write without an original-value guard and readback
- The G9 RAM unlocker proves RAM injection is safe (battery pull = stock),
  but the G95's memory map is unknown — treat the G9's addresses as
  **wrong until proven** on a G95
