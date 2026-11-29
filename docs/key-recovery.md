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

## Safety rules (from the community porting guide)

- Read-only first: establish word reads and known controls **before** any
  write
- Never write without an original-value guard and readback
- The G9 RAM unlocker proves RAM injection is safe (battery pull = stock),
  but the G95's memory map is unknown — treat the G9's addresses as
  **wrong until proven** on a G95
