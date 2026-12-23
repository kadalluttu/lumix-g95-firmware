# G95 update-signature analysis — ECDSA P-256 trust anchor located (2026-12-23)

Offline static analysis of the G95 (G90/G91) UPD update path, cross-referenced
against the G9 (flwrgirl `lumix-g9-firmware/docs/authentication.md`) and the
GX80 (NOVA `installer/project/gx80_pubkey_patch.py` + `installer/data/targets.json`).
**Recon only — no write path built or exercised; a real attempt crosses into
persistent-flash territory (see Safety boundary).**

## Verdict

The G95 updater verifies the UPD directory with **ECDSA P-256**, and Panasonic's
public key — the trust anchor — is a **64-byte blob in the RAM-resident program
image, reached by pointer indirection through a `.data` profile struct**. This is
the same weakness class NOVA exploited on the GX80 (key in swappable RAM `.data`,
descriptor `+0x58` → key). A RAM key-swap foothold is **architecturally available**
on the G95. Unproven on hardware: the `0x9c` write primitive's reach (never
exercised on G95) and any G95-specific extra defenses (anti-rollback version words,
policy bytes — see Open questions).

## The verified chain (all offsets: file in program.bin; link = 0x03E80000 + file)

1. **SD trigger** `FUN_03f7bc8c` (link `0x03F7BC8C`): builds `a:\%s.upd`
   (file `0xFBE08`) and `a:\%se.upd` (file `0xFBE14`), existence-checks via
   `FUN_041FF5B0`, assembles a descriptor (`uStack_24 = DAT_03F7BE20`), calls the
   updater main. Identical role to GX80's card-update flow.
2. **Updater main** `FUN_0401ACC6`: `.data` slots `DAT_0401AF78..AF8C`; the
   **profile-struct pointer lives at link `0x0401AF88`** (file `0x19AF88` →
   points to `0x0466B938`). Component-name strings `s_loader1/2/3`, `s_program`,
   `s_storage` at `0x0401AF90+`; iterates the directory and calls the verifier,
   then writes components (flash writer).
3. **Verifier** `FUN_0402E9BC` (called from updater main):
   - hashes `count*0x5C + 0x4C` bytes from internal offset `0xA0` (`FUN_0426AE58`)
     — **same formula as the G9** ("decoder hashes count * 0x5C + 0x4C bytes from
     inner offset 0xA0");
   - copies **64 bytes from `*(ctx+0x64 → profile) + 0x58`** (`FUN_041A8F64`) —
     the public key;
   - verifies the signature at internal offset `0x20` (UPD file offset `0x220` —
     matches firmware-format.md) via `FUN_042311D2` → `FUN_042B7712`;
   - then per-component SHA-256 record checks (32-byte memcmp, `FUN_04205DE8`);
   - algorithm selection via vtables: parser field `+0x2C` (hash: 2→`FUN_04230CFE`,
     3→`FUN_04230D86`), `+0x34` (cipher: 2→`FUN_04230E04`, 3→`FUN_04230F50`);
     jump table at file `0x7E85B0` (Thumb ptrs `0x04230CFB..0x0423105D`).
4. **ECDSA core** `FUN_042B7712`: textbook verify — computes `u1·G + u2·Q`,
   compares `R.x ≡ r (mod n)`. Curve constants in `.rodata` at file `0x6FD120+`
   (link `0x0457D120+`): prime `p`, generator `G` (`Gx` @ `0x0457D17C`, `Gy` @
   `0x0457D19C` — both match secp256r1 exactly), order `n` @ `0x0457D1DC`
   (matched exactly). Accessed via literal-pool slot `DAT_042B7794` (file
   `0x437794`) — the only literal ref to the constants.
5. **AES**: `FUN_042B7798` / `FUN_042B79AA` = T-table AES rounds with runtime
   table pointers (`DAT_042B7BA4/BA8/BAC/BB0`) — the 5-round AES-128-CBC
   component decryption (consistent with firmware-format.md and the recovered key).
6. **Profile struct** @ link `0x0466B938` (file `0x7EB938`), referenced once from
   the updater's `.data` (`0x0401AF88`):
   - region string `"jp"` (`0x0477671B`), profile file `"panasonic.json"`
     (`0x04776711`), algorithm `"ecdsa-p256"` (`0x04776706`) — strings contiguous
     at file `0x8F6706..0x8F671D`;
   - **length field @ +0x54 = `0x40`** (file `0x7EB98C`), **key pointer @ +0x58**
     (file `0x7EB990`) → `0x0466B8F6`;
   - two region records (`0x7EB940`, `0x7EB970`), each with three `0x05435F78`
     pointers (postboot5 LOAD-header boundary — module metadata) + Thumb fn
     `0x04B514EF`;
   - key→profile distance `0x42` — **identical to the G9** (key `0x887E62`,
     profile `0x887EA4`);
   - followed in flash by an erase-block table (`0x40DA0000`+ address/size pairs)
     and tag `"DYC0"` (`0x7EB994`).

## The key itself

**G95 Panasonic update public key @ file `0x7EB8F6` (link `0x0466B8F6`)**,
little-endian `x||y` (G9/GX80 convention). Verified genuine: passes the P-256
on-curve test `y² ≡ x³−3x+b (mod p)` (random-blob probability ≈ 2⁻²⁵⁷):

```
x = 3614749cc592b5904440a7e741adc98727f37015d146c2eeb74a1fc1250f3a84
y = 04290240926c888ca81df06d250d7205a6ba90a7767823ba550181cb70921410
sha256(blob) = 0a2af073d57bbb188a2392e65cf9da6e4dc8db698d6fd98815684122699f8e6b
```

- **Different from the G9 key** (G9 sha256 `35862012...`) → per-model key,
  consistent with the per-model AES key finding.
- **Byte-identical in the live RAM capture** (`program_ram.bin`, Dec 13) — the key
  and profile region are static at runtime (the 216 KB / 3 805-region flash↔RAM
  delta is elsewhere: runtime `.data` activity).
- Referenced exactly once in the image: from profile+0x58 (file `0x7EB990`).

**Second P-256 point** @ file `0x7E8568` (sha256 `93d5f3a9...`), referenced from
file `0x41FD04`, adjacent to the path string
`\PRIVATE\PANA_GRP\PAVC\LUMIX\ACTV\ACTIVE.LST` — likely the trust anchor for a
signed region-activation list (role unconfirmed). Also on-curve, RAM-identical.

## Runtime addressing (service-USB view)

Live probe (Dec 14 session, `captures/20261214T032711Z-probe/report.json`)
confirmed the program image at **`0x93E80000`** (entry trampoline bytes match);
runtime base = `0x90000000 + link base`. The same probe saw rootfs1 SquashFS at
`0x93100000` and rootfs2 at `0x93500000`.

Key-blob read-probe candidates (read-only, settle on next camera session):

| candidate | basis |
|---|---|
| `0x9466B8F6` | `0x93E80000 + 0x7EB8F6` — strongest (probe-confirmed base) |
| `0x0466B8F6` | flat link form |
| `0x8466B8F6` | `0x80000000 + link` (GX80 convention) |

Corroboration (2026-12-23): the Dec-14 capture `0x9473FC00-0x947F0000`
(`captures/20261214T033325Z-capture`) is **byte-identical to the flash image's
tail** (`program.bin[0x8BFC00:0x970000]`, 0 diffs / 721,920 B) — the `0x94`
window serves the program image verbatim, so the `0x9466B8F6` candidate is
expected to hit. The RAM capture's runtime deltas (`program_ram.bin`) live in
the low-offset `.data`/vector regions, not this tail. Staged read-only probe
wrapper: `tools/g95_sig_probe_session.py` (`--plan` / `--phase-a` /
`--phase-b before|after` / `--analyze`; write path unreachable by construction).

Profile fields to confirm: length `0x9466B98C` (= `0x40`), key pointer
`0x9466B990` (= `0x0466B8F6` or its runtime form). Compare reads against
sha256 `0a2af073...`. Note the service reader showed aliasing behavior in the
`0x0C8..0x0FC` window (identical content at 4 MB stride) — interpret reads with
that in mind.

## Comparison with the NOVA GX80 foothold

| element | GX80 (NOVA, proven) | G95 (this analysis) |
|---|---|---|
| interface | service USB `04DA:2370` | same (our tooling connects) |
| RAM write primitive | 16-bit writes, opcode `0x9c` | same opcode in our tooling; **unproven on G95 hw** |
| key location | RAM `.data` @ link `0x65B8D2` | RAM program image @ file `0x7EB8F6` (link `0x0466B8F6`, runtime `0x9466B8F6`) |
| key indirection | descriptor `0x65B914` → `+0x58` | profile `0x0466B938` → `+0x58` (same field offset!) |
| key format | 64 B LE point | 64 B LE point (verified on-curve) |
| swap method | 32 halfword writes, official-hash guard, readback verify | designable identically (guards: pre-hash `0a2af073...`, post-readback) |
| flash step | camera's own updater writes `key` pkg, then `loader6` pkg | same flow presumed; **G95 package builder + version/anti-rollback rules unknown** |

## Open questions (before any attempt)

1. **0x9c write reach** — does the G95 service write path reach `0x94xxxxxx`
   program RAM? (read path proven; write never exercised.)
2. **Anti-rollback / version gates** — GX80 required header version bumps
   (`header_bump` at `0x1c`/`0x2bc`); G9 docs mention a policy byte
   (`0x081C3444`) and boot-information conditions affecting verification. G95
   equivalents not yet modeled.
3. **Verification ordering** — where the signature check sits relative to the
   on-camera confirmation gate, and whether component SHA-256 checks (post-signature)
   use the manifest hashes we already have (they should — trivial to satisfy).
4. **Second key's role** — ACTIVE.LST trust anchor? If region rules are enforced
   via signed lists, a full NOVA-equivalent may need that key too (or the region
   gate bypassed separately — cf. GX80's `REGION-UNLOCK.md` manual service procedure).
5. **Recovery path** — an "identical"-package equivalent (stock content, custom
   signature) must be built and tested before any key flash.

## Safety boundary (unchanged, explicit)

- This is **reconnaissance**. No write path was built or exercised; nothing was
  sent to the camera.
- A real attempt = **persistent flash writes** (GX80 needed two: `key`, then
  `loader6`), outside the current RAM-only / battery-pull-is-stock envelope.
- Preconditions for any future attempt: Miaw's explicit decision, owner present,
  proven `0x9c` primitive, NOVA-grade guards (official-state hash before write,
  readback verification, refuse-rather-than-guess), and a tested recovery path.

## Reproduce

```sh
python tools/g95_update_sig_audit.py            # on-curve scan + profile wiring + verdict
```

Ghidra (project `g95link`, program.bin @ link base): runners on E:
`run-ghidra-dlist3.cmd` (verify cluster + UPD path), `run-ghidra-callers.cmd`
(caller map), `run-ghidra-key*.cmd` (verify-wrapper chain); outputs in
`E:\Hermes\lumix-g95-research\ghidra-out2\{dlist3,call,key,key2,key3}\`.
Cross-references: `lumix-g9-firmware/docs/authentication.md` (G9 framework),
NOVA `gx80_pubkey_patch.py` + `targets.json` (GX80 foothold).

## Signing scheme CONFIRMED + re-signer built (2026-12-23, offline)

The exact UPD signature scheme was verified against the stock
`firmware-src/G95__V12.bin` (103,067,136 B, sha256 `b9a1511d…`):

- **Message** = `UPD[0x2A0 : 0x2EC + count*0x5C]` (repeated header + component
  directory). count = LE32 @ `0x2E8` = 38 → message = `[0x2A0, 0x1094)`, 3572 B.
- **Digest** = SHA-256(message), consumed as a **little-endian** integer
  (`z = int.from_bytes(sha, "little")`).
- **Signature** @ `0x220` (64 B) = `r‖s`, each **little-endian**.
- **Public key** = 64-byte LE `x‖y` (the blob at program.bin file `0x7EB8F6`).
- **Outer CRC32** = LE32 @ `0x040` over `[0x200, EOF)` — must be recomputed after
  any edit inside that range (the signature at `0x220` is inside it).

Proof: the stock signature **verifies** with the Panasonic key under this scheme,
and all negative controls reject (flipped digest byte, flipped signature byte,
reversed digest). This matches the G9 community scheme exactly (LE x/y/r/s +
LE digest integer), confirming the G95 updater uses the same verifier family.

**Re-signer: `tools/g95_resign.py`** (`--selftest` / `--sign IN -o OUT` /
`--verify IN --key project|panasonic`). It signs the directory with the project
private key (`g95_project_key.pem`) using Panasonic's LE-digest convention
(sign with the reversed SHA under `Prehashed(SHA256)` so the library's BE `z`
equals Panasonic's LE `z`), writes LE `r‖s` to `0x220`, and refreshes the CRC32.
**Self-test PASSES**: stock verifies with the Panasonic key; a project re-signature
verifies with the **project** key and **not** Panasonic; CRC32 valid; a tampered
directory is rejected. So the tool produces valid project-signed UPDs offline.

**Scope / next:** this signs the directory **as-is**. Two follow-ups for a real
Gate 2/3 payload:
- **Route B (modified program.bin):** changing a component also requires updating
  that component's SHA-256 record (record `+0x1C`) and re-encrypting it
  (5-round AES-128-CBC). **The per-model AES key IS recovered** — `b84c0a94…e5ad`
  (try_keys.py, recovered 2026-12-13; `decode_all.py` decrypts all 29 components
  and every output matches its directory SHA-256). So decrypt→modify→re-encrypt→
  re-sign is fully offline-feasible; Route B is unblocked.
- **Route A (SD loader):** the loader/`key` packages are UPDs signed identically
  once their contents are built.
- The re-signer is the signing foundation; the package **contents** (what to sign)
  are the remaining Gate 2/3 design work.
