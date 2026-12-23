# Gate 1 — RAM Key Swap: Operational Plan

**Status: PREPARED, NOT EXECUTED.** Camera offline. This is the runbook for the
foothold entry point of the NOVA-port route. Nothing here writes to the camera
until an owner runs it with the camera present and signs off.

## What Gate 1 does (and does not do)

The G95 updater verifies every firmware/UPD package with an ECDSA P-256 public
key that lives in **RAM** (loaded from flash at boot). Gate 1 overwrites that
64-byte key in RAM with a **project key**, so the updater will then accept
**project-signed** packages.

- **Does:** make the running updater trust project-signed firmware (the entry
  point for flashing anything custom).
- **Does NOT:** persist. The key is in RAM only — a power cycle reloads the
  stock Panasonic key from flash. Persistence requires flashing a project-signed
  `key` package (Gate 2/3). Gate 1 alone changes nothing the camera keeps.
- **Does NOT:** unlock video features by itself. Features come from flashing a
  modified/payload firmware (Gate 2/3), which Gate 1 merely makes possible.

## Key facts (all verified)

| | Panasonic (stock) | Project |
|---|---|---|
| blob | 64 B, LE x‖y, on-curve P-256 | 64 B, LE x‖y, on-curve P-256 |
| sha256 | `0a2af073d57bbb188a2392e65cf9da6e4dc8db698d6fd98815684122699f8e6b` | `2998bcba20d31346a836ffefdcd01e473282db8cee31f800b6d451856babca9d` |
| source | program.bin file `0x7EB8F6` (read at runtime by the script) | `E:\Hermes\lumix-g95-research\keys\g95_project_pubkey.bin` |
| private key | n/a | `E:\Hermes\lumix-g95-research\keys\g95_project_key.pem` — **SENSITIVE, local only, NEVER commit** |

- **Link address** `0x0466B8F6`; **runtime** `0x9466B8F6`; **GX80 alias** `0x8466B8F6`.
  Phase A (2026-12-23) proved all three forms read the same physical RAM through
  the service interface.
- **Profile struct** link `0x0466B938`: `+0x54` len = `0x40` (64), `+0x58`
  keyptr = `0x0466B8F6`. The updater dereferences keyptr → reads the 64 B key →
  ECDSA-verifies. Swapping the blob at keyptr is sufficient; the struct is untouched.
- **No MPU/MMU remap** anywhere in the boot chain (flat physical map) → program
  RAM is writable; the key blob is not write-protected.

## Prerequisites (already satisfied)

- ✅ **Gate 0 PASSED** (2026-12-23): `0x9c` writes ACCEPTED (success ACK
  `0800ff01…`, capture `20261223T214642Z-write`). Write primitive hardware-proven.
- ✅ **Phase A**: key blob live-readable at all three address forms.
- ✅ Project key pair generated + on-curve verified; private key stored off-repo.
- ✅ `tools/g95_keyswap.py` written + offline-validated (key loading, classify,
  address forms). It orchestrates the proven `--write` guard pipeline.

## Execution sequence (when camera is online)

All commands run from `tools/`. Every write mode requires `--execute --yes`.

0. **`python g95_keyswap.py --status`** — READ-ONLY. Confirm live key =
   `PANASONIC (stock)`. If it reads anything else, STOP and investigate.
1. **`python g95_keyswap.py --verify-mapping --execute --yes`** — different-value
   write test on dormant BSS `0x08A9C000` (write `a55a`, readback, restore `0000`).
   Confirms a 0x9c *different-value* write actually LANDS + readback works +
   restore works. Gate 0 only proved same-value acceptance. **If this fails, STOP**
   — the key swap would be flying blind on address mapping.
2. **`python g95_keyswap.py --swap`** — DRY PLAN (no writes). Prints the 32
   halfword writes it would make. Review.
3. **`python g95_keyswap.py --swap --execute --yes`** — PERFORM the swap. 32
   guarded halfword writes (each `--expect-original` = the stock byte). Aborts on
   the first halfword whose readback mismatches, before touching the rest.
4. **`python g95_keyswap.py --status`** — confirm live key = `PROJECT (swapped)`.

**Undo (any time):** `python g95_keyswap.py --restore --execute --yes` writes the
stock key back. A power cycle also reverts (RAM key reloads from flash).

## Restore path (the safety net)

- The stock Panasonic key is **authoritatively recoverable** from `program.bin`
  (file `0x7EB8F6`) — the script reads it from there, so restore never depends on
  a hardcoded copy.
- `--restore` writes the stock bytes back halfword-by-halfword, each guarded.
- Worst case: a power cycle reverts the RAM key to stock automatically.

## Go / No-Go checklist (owner confirms ALL before step 3)

- [ ] Camera in **service mode** (DISPLAY + AF/AE LOCK at power-on), USB connected,
      `04DA:2370` Status=OK, service=WINUSB.
- [ ] **Battery full or AC** (a brownout mid-swap could leave a partial key).
- [ ] **Owner present** at the camera.
- [ ] Step 1 `--verify-mapping` **PASSED** (different-value write landed + restored).
- [ ] Step 0/`--status` shows **PANASONIC (stock)** immediately before the swap.
- [ ] Restore path understood (`--restore`, and power-cycle revert).
- [ ] Explicit owner sign-off for a write that **changes a real value** (the
      signature key) — this is the point of no return for update trust.

## Honest risks / caveats

1. **Address form of the key region is not independently verified offline.**
   Testing a write near the key is itself risky, so the key-region write form is
   confirmed only by the **first halfword's readback** inside `--swap` (it aborts
   if the first write does not land). `--verify-mapping` validates the mechanism
   on BSS, but BSS (`0x08…`) and the key region (`0x94…`) are different address
   ranges; the runtime form is the best-confirmed choice (Phase A read the key
   there) and the per-write readback is the safety net.
2. **Residual write risk:** if the first key write landed at an unintended address,
   2 bytes of project key would be written to unknown RAM. Mitigations: it is a
   non-destructive value, the BSS test confirms the mechanism, and `--swap` aborts
   + reports immediately on any readback mismatch.
3. **This is the point of no return for update trust** until restore/reboot. Until
   a project-signed package is actually flashed (Gate 2/3), the swapped key buys
   nothing persistent — so Gate 1 should not be run "just to see"; run it as the
   first step of a committed Gate 2/3 sequence.

## Next after Gate 1 (Gate 2/3 preview)

- **Re-signer:** build a UPD re-signer that signs project firmware with the
  project **private** key (`g95_project_key.pem`) so the swapped camera accepts it.
- **Flash `key` package:** with the updater now trusting the project key, flash a
  project-signed package that writes the project key to **flash** (persistence).
- **Flash payload:** Route A (SD-loader hook) or Route B (modified program.bin).
- **Tested restore-to-stock package** must be built and verified BEFORE the first
  persistent flash.
