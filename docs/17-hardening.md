# 17 - Hardening image h1: design, offline build and tests

**In plain words.** The stock R09 firmware lets anyone in Bluetooth range read and write the ring's memory, erase or
rewrite its flash, and wipe or reset it, all without pairing. This doc describes h1, a patched firmware image that
closes the memory reads and writes, the raw flash commands and most of the destructive commands. Three gaps stay
open: firmware updates are still not signed; anyone can still reboot, power off or factory-reset the ring; and live
sensor data stays readable. Until updates are signed, keeping the phone connected stays the main protection. The doc
also covers a serious new bug found on the way (a buffer overflow that could brick the ring) and the receive bound
that fixes it, shipped alone first as u1. Every h1 result here comes from emulation and fake rings; u1 also had a
full restore and reinstall on the ring.

This is the hardening design that followed the audit in [doc 16](16-security.md).
- **The design and tests in this doc are offline only.** Nothing was sent to the ring for them. Firmware code ran
  only inside the `emu.py` sandbox (an emulator that runs the real firmware code on the PC) and the fake rings.
- u1 (the receive bound alone) was later installed on the test R09. The vendor image was then restored through u1's
  own update code, and u1 was reinstalled. h1 was installed later still and is the base of the 1.0 firmware
  ([doc 20](20-r09-1.0-changes.md)).

How the work was done:
- separate designs for the assembler, the `c0` allow-list, the DE5B gate, the destructive commands and OTA
  authentication; one build;
- three independent review lenses (encoding, bypass, regression) over three rounds, with two fix rounds;
- then a final round of checks (§5): rebuild, update-path review, the leftover review items, and a full test run.

Terms used throughout:
- **6E40** and **DE5B** are the ring's two Bluetooth command services, named after the start of their UUIDs. Commands
  are one-byte opcodes such as `c0` or `bf`.
- **OTA** is the over-the-air firmware update.
- **`c0`** is a 6E40 command that reads memory. h1 keeps it but limits it to an allow-list of address windows.
- **`ringread.py`** is the project's read tool. Its phases A-E read different memory areas (phase E is live
  sensor data).
- **QRing** is the vendor's phone app.

Labels:
- **confirmed**: seen in disassembly or in emulation.
- **inferred**: a reasoned guess.

"Emulation" means the real firmware code running in `emu.py`, not the ring.

---

## 1. Bottom line

1. **h1 closes every Bluetooth read and write primitive found, except the update itself.** No pairing is needed
   for any of the commands below. Each was confirmed in emulation on the vendor image:
   - **Memory write:** 6E40 `bf` writes up to 8 bytes anywhere in memory.
   - **Memory reads:** 6E40 `c0`, `cd`, `0c`, `0d`, plus DE5B `62` and `5b`. `62` turned out to read **every byte
     of flash**, including the pairing keys. [Doc 16](16-security.md) had this only as inferred.
   - **Raw flash:** DE5B `61` copies up to 64 KB of RAM into flash, and `60` erases flash.
   - **New, and the most serious: a buffer overflow in DE5B receive.** One crafted unpaired frame (sent as several
     GATT writes, the Bluetooth write operation) can overwrite the update state and its callback pointer. The next
     update chunk can then erase and write **almost any flash sector**: all but the write-protected system config
     0x800000-0x800fff ([doc 15](15-system-images.md) §1). Targets include the pairing keys, the OEM config or the
     app header, which bricks the ring. It can also run code at an address the attacker chooses. This is a vendor
     bug, present in the stock firmware.
   - **Destructive commands:** wipe, factory reset, MAC rewrite and name write.
2. **What h1 does not close:**
   - **The update is still unsigned.** Anyone in range can still install their own firmware while the phone is not
     connected. Fixing that is H2 (§8), designed but not built.
   - `08 00` (reboot), `08 01` (power off) and `ff 66 66` (factory reset) still work for anyone. They would go
     behind a key in H1b (§8).
   - Live heart-rate, SpO2 and PPG data stays readable through `c0`, because `ringread.py` phase E needs it.
3. **Keep the phone connected.** The ring allows one connection, so until H2 this stays the main protection.
4. **Order: u1 first, then h1.** u1 adds only the receive bound. Each step is an install, a read check and a
   restore test.
5. **Status:** all suites pass in emulation (§5). u1 carried a full restore and reinstall on the ring. The ROM
   accepted a longer image (u1, 108 bytes longer than vendor; h1 is 276 bytes longer).

**Images** (built by `tools/build_h1.py`, reproducible, byte-identical on rebuild):

| Image | File (not published) | Size | sha256 |
|---|---|---|---|
| u1 | `RT09CR2_3.00.03_260929-u1-rxbound.bin` | 138,952 | `d91c09d0875dd0fe6fd19a37c771a20a3998ba6e405a47839e1c5dd0736156f6` |
| h1 | `RT09CR2_3.00.03_260929-h1-security.bin` | 139,120 | `4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada` |

The version string is unchanged (`RT09CR2_3.00.03_260929`). Tell the images apart by their sha256 or by the digest
at 0x826174. Vendor, u1 and h1 report the same DIS string (DIS is the Device Information service, where the ring
reports its hardware and firmware strings). On the ring, identify the image by `ringread.py` phase A or the
0x826174 digest.

**`h1-de5b-gate-draft.bin` in the same folder is a review-only build of two gate drafts: never flash it.**

---

## 2. What h1 contains

h1 is seven patch drafts (36 lines) plus two appended code blobs, 276 bytes in total at 0x847e0c-0x847f1f. They sit
in the free code flash ([doc 15](15-system-images.md) §1.1), which leaves 8,416 bytes free.

| Part | File | What it does | On the update path? |
|---|---|---|---|
| Debug gate | `patches/drafts/r4-debug-gate.patch`, without its `c0` line | 6E40 `bf` (write), `cd` (read), `ce` (I2C/GPIO test), `0c`/`0d` (leaks), `fe` (fake sleep), `c7` (sensor registers) and `18 01` (stack overflow) give the default refusal | no |
| `c0` allow-list | `h1_c0_guard.s` (168 B at 0x847e78), hook in `h1-security-gate.patch` | `c0` reads only these 7 windows: the app slot 0x826000-0x849fff, the update temp bank 0x84e000-0x871fff, and 5 small RAM windows for phase E. Anything else, or any range that wraps, gets `c0 ee` | no |
| DE5B raw flash | `r4-de5b-raw-flash-gate.patch` | `60`-`63` (erase, write, read, layout) → the dispatcher's default reply | dispatcher only (§5.2) |
| DE5B touch panel | `r4-de5b-tp-gate.patch` | `30`-`34` → default reply | dispatcher only |
| DE5B `5b` | `r4-de5b-5b-gate.patch` | `5b` (sends uninitialised stack; 6-7 days overflow its buffer) → default reply | dispatcher only |
| Destructive commands (H1a) | `h1-destructive-remove.patch` | `9c`, `81`, `c6 6c`, `a1 01/06/07`, `18 02/12/22/32`, DE5B `5a 02/04` refused with replies the firmware already uses elsewhere | no |
| **Receive bound** | `h1_rx_bound.s` (108 B at 0x847e0c), `h1-de5b-rx-bound.patch` | each fragment stores at most `min(declared, 0x504)` bytes; a declared length over 0x504 resets the receiver; an update chunk is refused unless `written + bytes <= 0x24000`, checked against that constant | **yes** (§5.2) |

**Hooks.** The three branches into the blobs (0x82bbe0, 0x82e2de, 0x82e51e) are `#hook` lines in the drafts.
- `fwbuild.py` treats them as comments.
- Only `build_h1.py` turns them into BL (call) instructions, taking the target from the blob it assembles in the
  same build.
- So no standard tool can build a hook without its blob. A review found that this mistake would have killed the
  update path (confirmed in the fake ring).

**Why the receive bound is in h1.** Without it, the overflow gives back everything the gates take away: arbitrary
flash erase/write and code execution. The bound has to sit on the update path, which breaks the project's rule
"never touch the OTA path". That is why u1 ships it alone first.

**Not in h1:**
- H1b (a key for `08`/`ff`);
- H2 (signed updates);
- encryption on the RX characteristics;
- R5 (6E40 checksum check, which closes nothing).

---

## 3. New findings (all confirmed in emulation on the vendor image)

| Finding | Detail | [Doc 16](16-security.md) said |
|---|---|---|
| **DE5B receive overflow** | `de5b_rx_fragment` 0x82e252 (final Ghidra name `de5b_rx_write`, tools/ghidra/symbols/10-gap4.csv) appends fragments with no bound. A first fragment declaring more than 0x504 bytes gets an error reply but stays in the receive state, so later fragments run on unbounded (52 KB reached). Trailing bytes in a 0x504-byte frame overwrite the update block at 0x20ab88: counters and `ota_status_cb`. Results: a call to any address, or forged counters that make the next `03` erase and write almost any flash sector (all but the write-protected system config 0x800000-0x800fff, [doc 15](15-system-images.md) §1; the 32-bit wrap from 0x84e000 reaches 0x84b000 FTL keys, 0x801000 OEM config and 0x826000 app header) | not known |
| DE5B `62` reads all flash | 0x82e9dc adds the caller's offset to 0x850000 with no check. On this ring the read goes through a ROM-patch hook that only checks the 512 KB bound. A refused read still sends `len` bytes of uninitialised stack | inferred |
| DE5B `61` / `60` | `61` never checks `len`: one request copies up to 0xffff bytes of RAM (0x20b1b0-0x21b1ae, which includes the key-field copy and the heap) into flash, and `62` reads them back. `60` never checks `end`, so it can erase the history | not known |
| DE5B `5b` | 683-1021 bytes, mostly uninitialised stack, go out. With 6-7 days it returns through a stale stack word (a crash) | not known |
| 6E40 `18 01` | stack overflow in `cmd_18_name` 0x82c006 | not known |
| Destructive inventory | `08 00` reboot, `08 01` / `9c` power off (`9c 9c` also wipes history), `81` MAC rewrite, `18 x2` name to flash, `a1 01` full wipe, `c6 6c` and `ff 66 66` factory reset, DE5B `5a 02/04` identity block | partly |

FTL in the table is the ROM's flash translation layer, the flash area that holds the settings and the pairing keys
([doc 04](04-storage.md)).

`ringread.py`, `fwupdate.py` and colmi-ring-tools never send any of these. The project's own app is limited to a list of
allowed frames (`isPermittedV1/V2`), and none of those frames changes in h1 (§5.1).

---

## 4. Design decisions

- **`c0` stays, as an allow-list.** Removing it would break every `ringread.py` phase.
  - With the list: phases A and E and the post-update check reads (0x826174, 0x82fa60, 0x84e000) still work.
  - Phases B, C and D (other flash, ROM, RAM) now fail cleanly.
  - The guard decodes address and length exactly as the vendor handler does, then calls the vendor sender with the
    checked values. So what is checked is exactly what is read. It uses no stack and no RAM.
  - A refused read of 14 bytes or less looks like data `ee 00..`, so readers should ask for at least 15 bytes.
- **Phase E stays (7 windows, not 2).** The first build dropped it on its own initiative; a review caught that.
  - The SpO2 sample buffer is static (`vc_dev` 0x20c300; its pointer comes from a `.data` word that nothing
    writes), so fixed windows are enough.
  - Cost: live HR/SpO2/PPG data is readable while the phone is away. Unpaired 6E40 history commands already expose
    health data (inferred), so this adds little.
  - A flash-only table (2 windows) is the option if phase E is not needed day to day.
- **Gated commands answer the way unknown commands already do.** That is `bc <cmd> 01 00 bf 40 00` on DE5B and
  `<op> ee` on 6E40. No new code paths.
- **Remove, don't gate, the factory and OEM commands (H1a).** No user flow needs them.
  - One silent change: if QRing has a rename feature, the reply looks normal but the name is not saved (inferred:
    no QRing traffic has been captured).
- **Two independent bounds on the update path.** Neither has to be perfect alone:
  - the receive clamp;
  - the update-chunk limit, checked against the constant 0x24000 and never against the forgeable size field.

---

## 5. How it was checked

### 5.1 Tests (all offline; final run on the images in §1)

| Suite | Result | What it covers |
|---|---|---|
| `build_h1.py` (h1 / u1) | 54 / 35 checks OK | assembled with `thumbasm.py` and checked by capstone; each blob entry has exactly one caller, its hook; only explained bytes differ from vendor; branchcheck D+V; the manifest matches exactly the 36 applied lines |
| `test_hardening.py` (h1) | 75 / 0 | (a) 6E40 sweep: 3,871 frames per image, now including the app's own sub-commands of every edited handler; only intended frames differ. (b) `c0`: 104 named cases (28 allowed, 76 refused) + 4159 model pairs; edges, wrap, len 0/512+. (c) DE5B sweep: 3840 frames per image (256 commands × 15 payloads), OTA instructions unchanged; `5b` stack-marker check. (d) update round trip vendor ↔ h1. (e) `ringread.py` phases A and E work, B-D refused. (f) pathcheck graph and branchcheck. (g) receive-bound attacks |
| `test_rxbound.py` (u1) | 17 / 0 | X1-X8 attacks: callback overwrite, forged counters, 52 KB run-on, oversize, trailing bytes, forged state incl. a 0-byte chunk on a full bank, short first chunk. A sweep of 3072 legitimate frames is identical to vendor. Update round trip vendor ↔ u1, repeated |
| `review_h1_bypass.py` (h1 full, u1 quick) | h1 7 / 0; u1 3 / 2 (R1/R2 expected: the `5b` gate is h1 only) | R1-R6: stack leaks, overflow, forged state, leak scans of every opcode with canaries |
| `test_branchcheck.py` | 29 / 0 (rerun) | dangling-hook images refused; all 17 patch files built alone are safe; 7 broken drafts refused by `build_h1.py` |
| `test_thumbasm.py` | 971 / 0 | 971 checks incl. a sweep of all 16-bit encodings |
| `test_fwupdate.py` | 20 / 0 | now also: an image with a hook but no blob is refused before connecting |
| `test_fwbuild`, `test_patches`, `test_emu` | 18 / 0, 432 / 0, 36 / 0 | unchanged suites (`test_patches` now has no expected failures) |
| `pathcheck.py` (7 h1 drafts) | PASS | with the reviewed KNOWN entries of §5.2; no direct boot-path hit (the +pointers boot graph reaches the edited handlers via `main`, and the receive bound via `gap_disconnect`, as for any handler change) |
| `branchcheck.py --vendor`, `fwupdate.py --dry-run` | PASS | branchcheck: vendor, step 1, step 2, u1 and h1; `fwupdate.py --dry-run`: u1 and h1, each would send 136 × `03`, nothing sent |

**Reviewer-built checks, run separately** (scripts and results not published):
- A load/store tracer ran over every 6E40 opcode (2,048 payloads each: 256 sub-bytes × 8 tails) and every DE5B
  command except the OTA commands 01-05 and 07 (1,024 payloads each). It found no access to the FTL,
  0x800000-0x801fff, the flash alias, the key-field copies or the heap.
- A stateful fuzz (300×25 6E40, 150×20 DE5B frames, including oversize and forged ones) found no secret hits and no
  callback change. Its script is `review_h1_seq.py` (with its tracer `review_h1_reads.py`). It was re-run on the
  final h1 (`4d8cf779...`, seed 5): "6E40 sequences: 300 x 25; secret hits none; faults none" and "DE5B sequences:
  150 x 20; secret hits none; faults none".
- Mutation runs: every deliberately broken version of the guard, the bound and branchcheck was caught. The
  reviewer's `a1` mutant (0x828132 `cmp r0, #4` → `#9`) slipped through the old sweep; part (a) now catches it.

### 5.2 Update-path review (pathcheck KNOWN entries)

pathcheck flags any patch byte in code that the update path calls directly. h1 has three groups of such bytes. I
reviewed each from the disassembly and a branch scan of the whole payload, and recorded it in `pathcheck.py`
`KNOWN`:
1. **Dispatcher gates** (`60`-`63`, `30`-`34`, `5b`; 19 bytes in `de5b_dispatch` 0x82f0fc).
   - Each changed branch is reached only when the command byte equals its own gated command. That is either a `beq`
     right after `cmp r7, #cmd`, or a fall-through after `cmp r7, #cmd; bne 0x82f1b4`.
   - The new target 0x82f1b4 is the existing default exit (`movs r1, #0; b 0x82f30c`).
   - The update commands 01-05 and 07 never take a changed branch. The executed dispatcher instructions for them
     are unchanged in emulation.
2. **Receive exits** (4 bytes in `de5b_rx_fragment` 0x82e252).
   - Two "ignore this write" exits move to an identical `pop {r4, r5, r6, pc}`.
   - The "declared > 0x504" error path jumps into the vendor's own state reset 0x82e2f4. `r6 = 0x50c` survives the
     call before it.
3. **The two generated hooks** (0x82e2de, 0x82e51e). pathcheck cannot see these, because it reads `#hook` lines as
   comments. `test_hardening` part f pins them.
   - `0x82e520` (the second replaced `ldr`) and `0x82e512` have no incoming branch.
   - `lr` is not live at either site.
   - The refusal exit computes 0x82e513 from `lr`. A literal would have made pathcheck cut `de5b_ota_cmd03`
     0x82e4ca (Ghidra `de5b_ota_data`) in two; a test caught that.
   - The allowed path restores the two replaced loads (`r6 = 0x84e000`, `r1 = 0x20aba4`) and keeps `r0`, `r4`,
     `r5`, `r7` and `sp`.

### 5.3 Review findings and what was done

| Finding (lens) | Severity | Fixed by |
|---|---|---|
| The receive overflow undid the gates (bypass) | blocker | the receive bound: `h1_rx_bound.s`, u1 step |
| `5b` left open (bypass) | major | `r4-de5b-5b-gate.patch` |
| Phase E dropped without asking (regression) | major | 7-window table; part (e) requires a usable capture |
| A hook draft built without its blob kills updates, and every tool accepted it (regression) | major | `#hook` directives; `branchcheck.py`; `fwupdate.py` preflight now refuses dangling BLs (me) |
| A 0-byte chunk at `written == 0x24000` still called the flash writer at 0x872000 (encoding) | minor | `bhi` → `bhs`, new X6 case (me) |
| The 6E40 sweep missed the app's own `a1`/`18`/`c6` sub-commands (regression) | minor | added to part (a) (me) |
| The fake rings left the DE5B TX ring pointer at 0 (bypass) | minor | `fakering_ota.py` sets `[0x20a66c] = 0x20aba4` like the ring (me) |
| The h2 design assumed h1 keeps a hole for an OTA key in `c0`; it does not (bypass) | minor | design notes corrected (§8) |
| Stale text in the design notes; "always" overclaim in the bound's comment | minor | corrected (me) |

---

## 6. Effect on the project's tools and apps

| Tool | On h1 |
|---|---|
| `fwupdate.py` | unchanged. Updates and restores work through h1's own update code (fake ring); its post-update check reads stay inside the allow-list |
| `ringread.py` | phases A and E work. B, C and D end with a read failure; use them only on an image without the `c0` allow-list (vendor, step-1/2 images or u1; u1 leaves `c0` unrestricted) |
| the project's app, colmi-ring-tools | all 84 frame forms the app is allowed to send, and the 19 DE5B requests, behave identically (emulation) |
| QRing (vendor app) | inferred: sync, settings and measurements unchanged. Power-off (`08 01`) and reset (`ff 66 66`) still work; `9c`, `c6 6c` and rename do not |

---

## 8. Later work (designed, not built)

- **H1b, a key for `08 00` / `08 01` / `ff 66 66`**.
  - 160 bytes plus a 4-byte hook.
  - The prototype and its test are `tools/h1_rx_guard.py`. Despite its name, it is the H1b key guard, not the
    receive bound, and it is not in this export. Its test: 29 passed, 0 failed.
  - It appends its blob at 0x847e0c on the vendor image, so on top of h1 it must move to 0x847f20 or later.
  - The vendor app's power-off and reset buttons stop working, and the user needs a key-sending tool.
  - Only after h1.
- **H2, signed updates**.
  - Three BL changes at the DE5B `01`/`02`/`05` stubs.
  - About 0.8-1 KB of new code in the dead LZO block 0x82fe3c-0x830291.
  - The tag is a 4-block CBC-MAC with the ROM's AES-256 over a hardware-RNG nonce, the control header and the
    SHA-256 digest. `02` is refused before any erase. `05` recomputes the tag from the temp bank, so the ROM's
    digest check then covers the whole image.
  - The key travels encrypted under the running key, so it is exposed in plain text only once, at first
    provisioning.
  - Rolled out permissive first (stage A), then enforcing (stage B).
  - **Prerequisites:**
    - h1 (the receive bound is mandatory: without it stage B can be bypassed);
    - a **new `c0` table with holes** at the key window 0x830270-0x83028f **and** its temp-bank copy
      0x858270-0x85828f, in the image that is running when a keyed image is uploaded. h1 has no such hole.
- **Encryption on the RX characteristics** (permission 0x10 → 0x80): only together with H2
  ([doc 16](16-security.md) §5 item 3).

---

## 9. Open issues and limits

> **From the R12 audit ([doc 19](19-r12-audit.md) §9.2; static only, not tested in emulation).**
> DE5B `5a 02` stores identity fields with the frame's own length (up to 255 bytes) into fixed fields with no end
> marker. Four places later copy a field by its string length into a fixed buffer: update `03`, the Device
> Information read, `5a 01`, and the advertising-name build at every start. So the H1a line that refuses `5a 02/04`
> is a memory-safety gate, not only protection of the identity block. Two things follow for h1:
> 1. Refusing `5a 02/04` closes the route for a ring whose stored fields are sound. Whether the R09's stored fields
>    are sound has not been checked (it needs a look at the identity block in the ring's private dump, or a read).
> 2. A ring that already holds an over-long field stays exposed. A complete fix caps those copies at the buffer size
>    or writes an end marker when the block is loaded. This is not designed yet, and the emulator tests of §5.1 have
>    no case for it.
>
> *(Later, the R12 R6 plan.)* A load-time cap was designed for the R12, but it patches the boot path, which the
> emulator cannot run, so the plan kept it out of R6. A second radio writer of the block, `18 x2` (up to 243 bytes),
> is also closed by h1's H1a `18` gate ([doc 19](19-r12-audit.md) §9.2). The plan kept the tested h1 for the R09.

- u1 carried a full restore and reinstall on the ring. Every h1 result in this doc is from emulation and the fake
  rings. The QRing effect is inferred.
- The ROM accepted a longer image (u1, 108 bytes longer), as the ROM model predicted (`romcheck.py`, header and
  digest). Before u1, the ROM had never been given an image whose length changed.
- `fwbuild.py build` still accepts a hand-built hook without its blob. `fwupdate.py` now refuses such an image, and
  only `build_h1.py` generates hooks.
- `branchcheck.py` hard-codes the 3.00.03 RAM-copied block 0x846fb0-0x847e0b. It cannot tell a present but wrong
  blob from the right one; `build_h1.py` checks that.
- `test_hardening` part (e) uses a sampler timed by the wall clock. Run it on a quiet machine: it failed once when
  run in parallel with other suites.
- 6E40 `01` (set time) stops in emulation at a ROM RAM vector (0x200120) on both images, so its tail was compared by
  reading the code only.
- The single-fragment case: a first fragment can still carry up to 249 bytes past its declared length (vendor
  behaviour). That is bounded and memory-safe.

---

## 10. Files

In `tools/` (files marked * are not in this export):

| File | What |
|---|---|
| `thumbasm.py`, `test_thumbasm.py`* | ARMv6-M Thumb assembler (no dependencies) and its 971-check test |
| `h1_c0_guard.s`, `h1_rx_bound.s` | the two blobs |
| `build_h1.py` | reproducible build of h1 and u1 (`--variant u1`) with static checks |
| `branchcheck.py`, `test_branchcheck.py` | preflight: refuse BLs into missing flash |
| `test_hardening.py`, `test_rxbound.py`, `review_h1_bypass.py`* | emulation tests |
| `h1_de5b_emu.py`, `c0lite_proto.py` | DE5B gate and `c0` guard prototypes and harness |
| `h1_rx_guard.py`* | H1b key-guard prototype and its test (§8) |
| `review/`* | reviewer-built checks of §5.1 |
| `patches/drafts/h1-security-gate.patch`, `h1-de5b-rx-bound.patch`, `r4-de5b-5b-gate.patch`, `h1-destructive-remove.patch`, `r4-de5b-raw-flash-gate.patch`, `r4-de5b-tp-gate.patch` | the drafts (plus the existing `r4-debug-gate.patch`) |

Design notes, build reports and test logs are not published.
