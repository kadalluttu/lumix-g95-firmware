# Lumix G95 Firmware Research

Community research and tooling for the **Panasonic Lumix DC-G95** (sold as
DC-G90 in Europe / DC-G91 in Germany — **the three models share one
byte-identical firmware image**).

Goal: understand the G95's firmware update format, decode its components,
and — following the G9 scene's lead — enable **RAM-based feature unlocks**
(V-Log L, recording limits, on-camera menus) with **zero permanent firmware
changes**.

## Status

| Milestone | State |
|---|---|
| Official firmware acquired & verified (all 3 regional variants, byte-identical) | ✅ |
| UPD container parsed, outer CRC32 verified | ✅ |
| All 38 components mapped (names, sizes, flags, IVs, plaintext SHA-256s) | ✅ |
| Component architecture identified (ThreadX main + embedded Linux + APU + focus system) | ✅ |
| Known community keys tested (G9, GM1/GM5) | ❌ per-model key — G95 needs its own |
| RAM map evidence (Panasonic's published Linux 3.18.18 source) | ✅ memory@90200000, slram→0x93E00000, program-base hypothesis 0x93E80000 |
| Session tooling (read-only probe + capture, WinUSB driver) | ✅ `tools/g95_usb_probe_windows.py`, `driver/` |
| Key scanner (batched, self-tested offline) | ✅ `tools/scan_key.py` |
| **G95 key recovery** (service-USB capture, 2026-12-13) | ✅ **key found: `b84c0a94e1938584aa529796fdb3e5ad`** |
| **Full decode** (all 29 encrypted components verified against directory SHA-256s) | ✅ |
| Analysis (Ghidra/QEMU) → RAM unlock (V-Log L, recording limits) | ⏳ next |

## Quick start

```sh
# firmware: download from Panasonic (the license page is a JS form — the
# real URL is behind a CGI redirect), then:
python3 tools/analyze_g95.py G95__V12.bin   # parse + verify the container
python3 tools/try_keys.py G95__V12.bin      # test known keys (currently: none work)

# key-recovery session (Windows, camera in service mode — see
# docs/key-recovery.md for the full runbook):
python3 tools/g95_usb_probe_windows.py --identify            # service interface present?
python3 tools/g95_usb_probe_windows.py --control            # known control word
python3 tools/g95_usb_probe_windows.py --probe 0x93E80000   # bounded 1 KiB probes
python3 tools/g95_usb_probe_windows.py --capture-program 0x93E80000 G95__V12.bin
python3 tools/scan_key.py G95__V12.bin <capture-dir>/memory.bin   # find the key
```

## What's inside the G95's firmware

38 components — the same UPD format as the G9/GX9, 5-round AES-128-CBC
encryption (standard AES does **not** work — truncated key schedule):

- `loader1/2/3`, `zboot` — boot chain
- `program` (9.9 MB) — main ARM system (ThreadX on Cortex-A7, like the GX9)
- `postboot1–5` — auxiliary system images
- **`dtb` + `zimage` (2.5 MB Linux kernel) + `rootfs1/2` (16.5 MB)** — an
  embedded Linux system, like the GX9
- `apu_boot`/`apu_inst` — audio processing unit
- `focus_selec` (33.5 MB) — the autofocus system
- `eep_*` — calibration/config EEPROM images
- 8 **unencrypted** components (network/wifi/nfc info) — all factory-blank

## Roadmap to a G95 RAM unlock

1. **Key recovery** (needs the camera, ~30 min): boot into service mode,
   read the main program over the service USB interface (protocol fully
   documented by the G9/GX9 scene), scan for the 16-byte key → decode all
   38 components. Method: [docs/key-recovery.md](docs/key-recovery.md)
2. **Analysis**: Ghidra/QEMU the decoded images (the G9 project runs the
   camera's own UI in an emulator)
3. **RAM injection** (the G9 model): inject an unlock payload at runtime
   via the service-mode USB path + the V-Log L "Import Activation Code"
   trigger the G95 shares — zero flash writes, battery pull = stock

## Credits

- [flwrgirl/lumix-g9-firmware](https://github.com/flwrgirl/lumix-g9-firmware) —
  G9 decryption, format docs, MIT AES implementation used here
- [flickering-star/lumix-firmware-research](https://github.com/flickering-star/lumix-firmware-research) —
  GM1/GM5/GX9 research, service-USB protocol, porting guide
- [anthtogs/lumix-g9-ram-unlocker](https://github.com/anthtogs/lumix-g9-ram-unlocker) —
  the G9 RAM mod this project aims to generalize

## ⚠️ Disclaimer

Investigating camera firmware — especially service mode and RAM writes —
can permanently damage your camera and void your warranty. By using
anything from this repository you accept all risks described in
[DISCLAIMER.md](DISCLAIMER.md). MIT license — see [LICENSE](LICENSE).
