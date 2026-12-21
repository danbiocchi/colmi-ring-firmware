# 13. Gap package 4: verifying the high-impact open questions, plus symbol de-confliction

**In plain words.** This chapter checks the open questions that mattered most for changing the R09's firmware and
for the app. The answers come from reading the firmware file and saved Bluetooth traffic. Later updates add results
from the ring's ROM and from installs on the test ring. The main results: the bootloader copies a firmware update
into place, and an update cannot reach the area that holds the boot code and the Bluetooth stack. Some commands are
dangerous. `a1 01` erases all health history and resets the user config. `9c` and `08 01` switch the ring off until
it is put on the charger, and `9c 9c` also erases history. The chapter also fixes several unit and naming mistakes
in other chapters, and gives each address that had conflicting names in the symbol files a single name.

Firmware: `RT09CR2_3.00.03_260929.bin` (R09, hardware RT09CR2_V3.0).

This is static analysis only. The sources are:
- Ghidra decompilation (`tools/ghidra/out/decomp`).
- capstone disassembly (`tools/disasm.py`, `xrefs.py`, `stores.py`).
- The real Bluetooth captures (not published).

Nothing was executed or emulated, and no device was contacted for this work. Some later updates quote results
measured on the test ring. Symbols: `tools/ghidra/symbols/10-gap4.csv`.

Confidence words mean the same as in the other chapters:
- **confirmed**: read in code (and in a capture where noted).
- **likely**: clear from code, but part of the meaning comes from outside the image (ROM, vendor SDK conventions).
- **inferred**: reasoning only.

Terms used throughout:
- **OTA**: an over-the-air firmware update, sent to the ring over Bluetooth.
- **6E40** and **DE5B**: the ring's two Bluetooth command channels. 6E40 carries the short commands (doc 02). DE5B
  carries bulk data such as history and OTA images (doc 03).
- **ROM**: the chip's built-in read-only code. The app image cannot change it.
- **SDK**: Realtek's software kit that the vendor firmware was built from.
- **DIS**: the Device Information service, where the ring reports its hardware and firmware strings.
- **Steps 0-3b**: this project's installs on the test ring. **Phase A** is the read-back of the ring's whole app
  image that is compared with the file.
- **u1**: this project's security image ([doc 17](17-hardening.md)).

New tools (all read-only):

| Tool | Purpose |
|---|---|
| `tools/hdrdigest3.py` | Wider brute force for the header +0x174 digest (see 1.2) |
| `tools/gap4_captures.py` | Per-opcode summary of every captured 6E40/DE5B frame (jsonl + sqlite) |
| `tools/ghidra/scripts/reconcile_symbols.py` | Finds addresses with conflicting names across the symbol CSVs and picks one by fixed rules (section 5) |

---

## 0. Summary: the answers that matter

| Question | Answer | Conf. |
|---|---|---|
| OTA bank scheme | **Copy, not swap.** The image is linked for 0x826400 and staged at 0x84e000. `dfu_check_and_activate` is the SDK `dfu_check_checksum`. The bootloader copies a *ready* temp image over 0x826000. The app code alone does not show the scheme (1.2), but the ROM dump does: this ring's bank selection runs in single-bank mode and calls the copy routine 0x3f07e. Phase A proves the copy in the 6 installs that changed the app (steps 1, 1b, 2, 3, 3b-1, 3b-2). Step 0 re-flashed the same image, so it is only consistent with a copy | confirmed |
| Temp bank 0x84e000 | The OTA writer uses the literal 0x84e000. The size limit (body ≤ 0x24000) makes the bank end **exactly** at 0x872000, where the sport log starts. The OEM config sets the temp bank to 0x84e000, 0x24000 bytes (doc 04 §2.1), and the gate-3 dump held a copy of the app there. 3.00.03's writer has since installed images through it in steps 0-3b (in step 3b-1 it was u1's bounded copy of that writer). In the full flash compares after steps 0 and 1, the history area changed only by newly logged activity | confirmed (doc 04 §2.1) |
| Header digest +0x174 | This is the SDK `sha256` field, right after the 260-byte `rsaPubKey` slot at 0x70. **Solved**: SHA-256 over header[0x0c:0x174] + header[0x194:0x2f0] + header[0x3f0:0x400] + payload. It was read from the ROM and proven on hardware by step 1. The earlier search over about 15 M contiguous ranges (1.4) found nothing, because the real coverage skips two header ranges. That search is kept for the record | confirmed |
| 0x802000-0x825fff | No app code reads or writes it. Only the ROM reaches it (OTA header image 0x2790, and the upper stack 0x279a through `get_image_entry_by_id`). A DE5B app OTA never touches it. Its contents are mapped from the flash dumps: OTA header, ROM patch, boot stub and Bluetooth upper stack (doc 15 §1-4). It was identical before and after steps 0 and 1 | confirmed (no access; contents: doc 15 §1-4) |
| `ring_erase_all` unaligned erase | The app's own sub-sector code proves the authors treat `rom_flash_erase(2, a)` as "erase the whole 4 KB sector containing a". The erase at 0x876800 clears 0x876000-0x876fff (both sleep rings) and nothing else. It cannot harm code or config | likely |
| `08 01` / `9c` power-off | Ship-mode write, then a spin loop until input power appears, then a WDG (watchdog) reset. **The ring always recovers on the charger.** Whether reg6 bit5 is BATFET-off does not change that outcome | confirmed (flow) / likely (bit) |
| **New: `a1 01` wipes everything** | When the ring is not charging, `a1 01` invalidates user config, erases **all** health history and the sport log, clears the saved clock, and only then starts the calibration session. `a1 06` runs the same session without the wipe. Doc 05 §6.3 missed this (corrected there) | confirmed |
| 0x20bd48 lockout | It holds a once-a-minute copy of the sleep-engine state. Value 1 = LOCKOUT: off the finger for 2+ min, or <2 activity/min for more than 150 min. All six automatic starts skip while it is 1. It does **not** mean "1 = asleep" | confirmed |
| `78` frame | Bytes 9-11 = **distance in metres**, bytes 12-14 = **calories in cal (1/1000 kcal)**. Doc 02 had these two swapped (corrected there) | confirmed |
| `43` hourly activity | `calLE16 @7`, `stepsLE16 @9`, `distLE16 @11`. dist is in metres. cal is 0.01 kcal when request byte 5 = 1 (colmi-ring-tools), or cal truncated to 16 bits when byte 5 = 0. Checked against captures | confirmed |
| Workout TLVs | TLV means type-length-value field. 03 = distance in m, 04 = calories in **cal** (not ×10), 05 = average speed in m/s (integer), 06 = max speed in cm/s. Record words 0x20-0x2b are **never written** (always 0) and never sent | confirmed |
| 37 / 39 | 37 = stress ring 0x87b000, 39 = HRV ring 0x87c000. Shown by the dispatch, the reader descriptor, the writer chain and a capture | confirmed |
| `02` | Shake-for-photo enable (0x20bda6), not an HR flag | confirmed |
| `3c` / `01` reply bits | Constants in code. The vendor app defines their meaning. The R12 ring returns different `01` bytes, so they are per-model feature flags | confirmed (values) |
| MTU | MTU is the largest Bluetooth packet the link allows. `01` first sends `2f <MTU-3>`. The capture shows `2f f4` = MTU 247 accepted. DE5B reply limit = 7·min(MTU-3,182) − 6 bytes | confirmed |
| HR ops slot 6 (0x8354dc) | Returns `hr_drv_ctx+0xa == 2`. **Unreachable**: no code dispatches through the ops table | confirmed |
| Symbols | 755 addresses (636 code/ROM, 119 data) carry conflicting names (753 in a later recount, §5). `10-gap4.csv` gives each of them one name in 773 rows: 720 by rule and 53 by hand. The hand rows also name this package's own functions, which were not conflicts, so the two numbers add up to more than 755 (see §5). The file keeps the alternatives in the comment. `11-final.csv` settles the last duplicate names (final merge, see §5) | done |

---

## 1. Firmware modification path (OTA activation)

### 1.1 `dfu_check_and_activate` 0x826f2a = SDK `dfu_check_checksum` (confirmed code)

Disassembly 0x826f2a..0x826f86. It matches the Realtek SDK `dfu_api.c` routine line for line:

```
bool dfu_check_and_activate(u16 image_id, u32 offset):        // OTA passes (0x2793, 0); result ignored
    err = 0; ok = 0
    if image_id == 0xfffe:                                       // SDK "user data" image
        addr = rom_flash_partition_addr_get(5) | 0x01000000     // 0x80b8; 0x01000000 = non-cache alias
    else:
        addr = rom_get_temp_ota_bank_addr_by_img_id(image_id)    // 0x8b94
    if addr == 0: err = 1
    else:
        if rom_is_ota_support_bank_switch() == 0: addr += offset // 0x8b7a; single-bank layout
        ok = rom_dfu_check_checksum(addr)                        // 0x8a5c (ROM image check)
        if ok: dfu_set_image_ready(addr)                         // 0x826f16 -> rom 0x3ed1a
        else:  err = 3
    log(addr, err, ok)                                           // rom 0x5aa8, 3 args
    return ok
```

The same `0xfffe → rom_080b8(5)` pattern appears in unused library DFU code at 0x826bf2, 0x826c3c, 0x826d34,
0x826dc2 and 0x826ff8.

`app_main_entry` 0x838b46 calls `rom_07c44(rom_080b8(7), rom_0813a(7)/[0x2003dc])` just before `os_sched_start`.
That is the SDK's `ftl_init(partition_addr(FTL), partition_size(FTL)/page)`. The FTL (flash translation layer) is
the ROM's small store in flash for the user config, settings, sensor calibration and Bluetooth bond keys (doc 01
§7.3). So the old
names `rom_clk_get_080b8` / `rom_clk_get_rate_0813a` / `rom_clk_div_set_07c44` are replaced by
`rom_flash_partition_addr_get` / `rom_flash_partition_size_get` / `rom_ftl_init` (**likely**).

### 1.2 Copy or swap? (copy: confirmed from the ROM)

- **The image must be copied.** The header's `exe_base` = `load_base` = 0x826400, and the code is
  position-dependent (absolute literals such as timer callback 0x82a0a1). An image staged at 0x84e000 cannot run
  there, so it must be copied to 0x826000.
- **The app code does not show the branch.** The single-bank branch (`offset` added when `bank_switch()==0`) is
  the SDK's non-switch path. There a temp area holds the new image until the bootloader copies it. But the code
  does not say which branch this ring takes. The return value comes from ROM, and the only caller passes
  `offset` = 0, so both branches check the same address (verifier correction). The branch is therefore no
  evidence either way.
- A real vendor OTA worked on the test ring, and the ring then ran code linked at 0x826400.
- **Why images ship with `ctrl_flag` = 0x0981** (bit 7 `not_ready` = 1): `dfu_set_image_ready` then only has to
  program the bit 1→0 (0x0981 → 0x0901), with no erase (likely). **A modified image must keep bit 7 set.** An image
  sent with `not_ready` = 0 would probably look ready even if the ROM check failed (inferred). The bootloader clears
  bit 8, `not_obsolete`, after the copy (confirmed: ROM 0x3ed24).

### 1.3 Temp bank 0x84e000-0x871fff (confirmed, doc 04 §2.1)

- **Writer and ROM agree.** `de5b_ota_data` writes to the literal 0x84e000 (pool 0x82e700). It does not ask the ROM,
  and the ROM later checks `rom_get_temp_ota_bank_addr_by_img_id(0x2793)`. Updates only work if the two agree, and
  they did work.
  - Caveat (verifier): the update that worked was received by **3.00.02**, whose writer is not in this file. The
    argument assumes 3.00.02 used the same literal. That is very likely but not checked.
  - *Update:* 3.00.03's own writer has since installed images through 0x84e000.
- **The size limit fits the bank.** The accepted total is ≤ 0x24050 including the 0x50 wrapper (`de5b_ota_init`:
  0x2800 ≤ total < 0x24051). So the body is ≤ 0x24000, and 0x84e000 + 0x24000 = **0x872000** = start of the sport
  log. The limit was chosen to fit the bank.
- **Verifier correction: the captures do not show history surviving the OTA.**
  - In `first-sync` (before the update), every history query (`15`, `37`, `39`, `43`) returned empty (`ff`).
  - The hour-15 `43` entry in `after-fw-sync` (86 steps, 60 m) is the first activity ever returned. Nothing shows
    it was recorded before the update.
  - So the claim that the OTA leaves 0x872000+ alone rests on the size limit and the write code, not on a capture.
  - *Update:* later full flash compares before and after an update show it. History changed only by newly logged
    activity.
- **Edge case to avoid when sending your own images.** The write guard is `written < total`, and total includes the
  wrapper. So one extra chunk (≤ 0x502 data bytes) can be written, up to body + 0x551.
  - The erase-ahead of the next sector (`(written+n-1)` crossing a 4 KB boundary) runs **before** that guard
    (0x82e532-0x82e548, guard at 0x82e550).
  - So every chunk sent after the guard trips still erases a sector, without writing anything. The erase can reach
    body + 0xa52. If that reaches 0x24000, **sport-log sector 0x872000 is erased**.
  - One extra chunk is harmless only for body ≤ 0x23aaf. Any number of extra chunks is harmless only for body ≤
    0x235ad.
  - The simple rule: never send more than the declared length. An overrun also makes `04` fail (it needs written ==
    total − 0x50 exactly), so the image is never activated.

### 1.4 The digest at header +0x174 (solved later; below is the earlier search, kept for the record)

The answer: the digest is SHA-256 over header[0x0c:0x174] + header[0x194:0x2f0] + header[0x3f0:0x400] +
payload. The rest of this section is the earlier search, which found nothing.

- **Header layout** = SDK `T_IMG_HEADER_FORMAT`:
  - ctrl header (12), uuid, exe/load/len/image_base, git version at 0x60;
  - `rsaPubKey` N[256]+E[4] at 0x70..0x173 (all zero here);
  - **`sha256[32]` at 0x174**;
  - then 68 reserved bytes and an extra-info block at 0x1d8 (`01 d1 85 0e a0 5d 84`, not a CRC32/sum32/SHA prefix
    of any obvious range).

  The OTA header uses the same family: `get_image_entry_by_id` 0x826490 indexes a per-image table at
  header +0x194 + (id−0x2790)·8.
- **What `hdrdigest3.py` tested** (on top of `hdrdigest.py`/`hdrdigest2.py`), all as SHA-256:
  - every 4-aligned [s,e) inside the header;
  - every 4-aligned start in the header to **every** 4-aligned end up to EOF, and up to a 0xff-padded 4 KB boundary;
  - unaligned starts 0..0x20 and 0x194..0x1e0 with 0x00 padding;
  - header-subset + payload, and payload + header;
  - each with ctrl_flag ∈ {orig, 0x0901, 0x0901&~0x80 variants, 0x0181, 0x0980, 0x0001}, and the digest field kept,
    zeroed or 0xff.

  **No match.** The verifier also tried ranges that **skip** the digest field: every 4-aligned start below 0x174
  joined to 0x194..every 4-aligned end up to the 0xff-padded 4 KB end, with ctrl_flag original/0x0901/0x0001. It
  also tried the payload alone, from 0x400 to every end. No match either.
- **Conclusion at the time.** The ROM check either hashes something non-contiguous or transformed (for example after
  byte swapping, or in the hardware SHA engine's word order), or the value was computed before a post-build patch
  by the vendor tool. This could not be settled without the ROM.
- **Practical consequence at the time.** *(Superseded: the digest is solved, and step 1 ran this one-byte test and
  passed. For prior work, see [doc 18](18-prior-work.md).)* A modified image could not yet be given a correct
  digest. The safe experiment on the spare ring was to flip one byte in a dead area (for example inside the unused
  `dfu_*_unused` code) and keep everything else. If the ROM check covers that byte, `not_ready` stays set. By the
  SDK design the bootloader then ignores the temp image, so 3.00.03 keeps running and the DIS revision stays the
  same (inferred; the bootloader is not in the image). The community "recompute the digest" claim in the audit is
  **unverified** here.
- **Fallback before any risky step.** The ROM has a special boot mode (`rom_boot_mode_check` 0x8a46, HCI/download)
  that the app image cannot disable. On the PCB it would be the recovery path. *Updated:* it is confirmed that the
  ROM picks download mode from pad P0_3 before any flash code runs. SWD (the chip's debug port) is probably left on
  P1_0/P1_1. Where these pads are on the R09 board is still unknown (doc 15 §6).

### 1.5 0x802000-0x825fff (confirmed: no app access)

`flashlits.py` shows no `ldr` of any address in this range. The hits 0x802101/0x802102/0x8020e1/0x803117 are
constants inside code.

Access happens only through ROM, all via `get_image_entry_by_id` 0x826490 (used for the upper stack 0x279a):
- `rom_get_ota_header_addr` 0x53a4 (image 0x2790);
- `rom_check_header_valid` 0x8a82;
- `rom_get_header_addr_by_img_id` 0x8ae2.

The likely contents, in SDK order, are the OTA header, the boot patch images and the upper-stack image (confirmed
from the flash dumps in doc 15 §1-4). The DE5B OTA writes only 0x84e000+, so an app update cannot damage this area.
The bootloader's copy writes only 0x826000..0x826000+body.

---

## 2. Destructive paths

### 2.1 `rom_flash_erase` semantics and `ring_erase_all` (likely)

- **Wrappers.** `flash_erase_sector` 0x829630 = `rom_flash_erase(2, addr)` and `flash_erase_block64k` 0x829654 =
  `rom_flash_erase(4, addr)`. That matches SDK `T_ERASE_TYPE` (1 chip, 2 sector, 4 block).
- **Proof of the authors' sector model.** `ring_erase_unit` 0x829a48 erases 0x1000 units directly. For 0x400/0x800
  units it does a read-modify-write:
  1. align down to 4 KB (`lsls #0x14; lsrs #0x14; subs`);
  2. copy the sector to `hist_rmw_buf` 0x208cb0;
  3. fill only the unit with 0xff;
  4. erase the aligned sector and write it back.

  `ring_write` 0x829892 does the same. Nobody writes that code unless `rom_flash_erase(2, a)` erases the whole
  sector.
- **The one unaligned ring.** `ring_erase_all` 0x82984e calls `flash_erase_sector(step_base)` directly. All ring
  bases are 4 KB aligned **except** `hist_desc_sleep` 0x876800. For that ring it inspects 32 records
  (0x876800-0x8777ff, which runs into SpO2) and erases at 0x876800. With the app's own model, that clears
  **0x876000-0x876fff = both sleep rings**. If the ROM rejected unaligned addresses (no evidence), main sleep would
  just stay. Either way **nothing outside 0x876000-0x876fff can be hit**: no code, config or FTL.
- **Erase order.** The callers always run `history_erase_all` (SpO2 included) **before** `activity_sleep_erase_all`:
  0x82754a, 0x8276ce, 0x827cb0 and 0x828166. So the SpO2 condition in doc 04 §10 never fires. The real rule:
  **naps (0x876000) are wiped only if the main sleep ring holds a record. Otherwise they survive a "wipe all".**
- **The secondary ring** has no explicit erase-all of its own. (Verifier correction: 0x8459b0 has no literal, but it
  is referenced as `hist_desc_activity`+0x18 at 0x8315ca, 0x831838, 0x8319a4 and 0x831c1a for reads.)
- **One more `ring_erase_all` caller.** `ring_find_or_alloc` 0x8299b8 (called from `ring_write`) erases the whole
  ring when it finds neither the key nor an empty slot. For main sleep that only happens when every main slot is
  used, so the outcome is the same as above. Normal rotation never gets there, because `ring_find_or_alloc` erases
  the next unit ahead with `ring_erase_unit`.

### 2.2 Power-off `08 01` / `9c` (confirmed flow)

- **Dispatch.** Stage 2 `08 00` → `system_reboot` 0x8276ac and `08 01` → `system_power_off` 0x827626 (0x82c662).
  Stage 1 `9c` → 0x82bbb6 → `cmd_9c_poweroff_wipe` 0x827cb0. **0x827626 is power-off. `00-known.csv` calls it
  `system_reboot`, which is wrong.**
- **What `cmd_9c` does.** It acks and stops the raw timer. Only for `9c 9c`, it then wipes: user cfg invalidate, all
  rings, sport log, saved clock 0x208be8. Then it **always** resets the HR state (0x8359bc) and calls
  `system_power_off`. It is not `a1 9c` and not a reboot (the doc 04 §10 row is wrong). On the charger
  `system_power_off` returns at once, so on the charger `9c 9c` only wipes.
- **`charger_ship_mode_power_off` 0x829548**, in order:
  1. apply defaults;
  2. `charger_set_ship_mode` (reg 6, width 1, shift 5, value 1), up to 3 tries 20 ms apart;
  3. clear 0x209cff;
  4. `while charger_no_input(): delay(100)`;
  5. `WDG_SystemReset(1, 0xd0)`.
- **reg6 bit5.** The field layout of regs 0-5 (VIN_DPM 3880+80n / IIN 50+30n, ICHG 8+8n, IDSCHG/ITERM, VREG
  3600+15n, watchdog/timer bits) is the AW32001-class wearable linear-charger layout. In that class, REG06 bit5 is
  the BATFET disable (ship mode) bit. That makes the meaning **likely**. The part number is still unknown (address
  0x07, ID nibble 0xE).
- **The outcome does not depend on it.** Either power is cut, or the app task spins with BLE stopped. In both cases
  the ring comes back when it is put on the charger (cold boot, or WDG reset 0xd0). An I2C failure reads as "no
  input" and keeps it spinning until reg8 reads power-good.

### 2.3 New: `a1 01` is a full history wipe (confirmed)

`cmd_a1_raw_sensor` 0x828104, sub 01 (0x828166), runs this sequence when the ring is off the charger:
1. `stub_833a20`;
2. `user_cfg_invalidate` 0x829768: FTL 0x400 is marked invalid, so defaults are applied **and history is erased
   again** at the next boot;
3. `history_erase_all`, `activity_sleep_erase_all`, `sport_log_reset`;
4. `time_clear` (0x208be8 = 0);
5. `stub_83ab40`;
6. the calibration session: back up and zero the cal triplets, `hr_close(0xffff)`, `hr_open(0x40)`.

`a1 06` runs the same session **without** the wipe. The extra calls in `a1 01` (0x833a20, 0x83ab40 and
0x83ab48(100, 10000)) are empty stubs.

The captures contain only `a1 04 04` and `a1 02` as transmitted commands, so colmi-ring-tools never sent it. The captures do
not cover the vendor phone app's traffic.

**The app must never send `a1 01`. Use `a1 06` if a calibration session is ever needed.**

The complete list of commands that erase history:
- `9c 9c`;
- `a1 01`;
- `ff 66 66[ 66]`;
- `c6 6c`;
- a user-config version ≠ 5 at boot (this also happens on the boot after `a1 01`).

The stage-2 `7c` copy that would also wipe (0x82c51a) is unreachable, because stage 1 handles `7c` at 0x82ba22 →
0x82b778.

---

## 3. App correctness

### 3.1 The 0x20bd48 lockout (confirmed)

- **Who writes it.** `sleep_state_cached` 0x20bd48 is set only by `activity_minute_tick` 0x8316e8
  (`= sleep_minute_tick()`, 0x844454). It is zeroed by 0x831aae and by the 0x40-byte block memsets in 0x8318ba and
  `activity_sleep_erase_all` 0x831ac0. `sleep_state_cached_get` 0x831a16 returns it. The three earlier names
  (`activity_state_get`, `sleep_state_get`, `sleep_state_cached_get`) all mean this getter.
- **Values** (from 0x844454/0x844858/0x844684/0x84453c):

  | Value | State |
  |---|---|
  | 0 | monitor (awake) |
  | **1** | **LOCKOUT** |
  | 2/3/4 | asleep (= current segment type) |
  | 5 | wake candidate |

- **Entering 1** (`sleep_state_monitor` 0x844858), any of:
  - not worn for 2+ minutes (`0x20cdd4 > 1`);
  - `still_minutes` (consecutive minutes with activity < 2) > 150, which also raises event 7;
  - onset rejected with still ≥ 86.
- **Leaving 1.** A minute with activity > 4 starts a wear check (`wear_check_start`). A later minute with
  `hr_is_worn()` returns to 0.
- **Effect on measurements.** All six automatic starts do `bl 0x831a16; cmp r0,#1; beq skip`: HR 0x8346ac, sleep-HR
  0x8347aa, SpO2 0x8343f4, stress 0x834b4e, HRV 0x834ce4, temperature 0x834f44. The cache is updated once a
  minute, so it lags by up to 1 min.
- **App effect.** Data gaps after the ring sat still (on a table, or on a very still wearer for 2.5 h) are by
  design. Moving the ring (activity > 4 in a minute) is what re-arms it.
- `sleep_state_edge_poll` 0x827170 only drives the gesture module (post 2 when entering 2..5, post 3 when leaving).
- **`hr_auto_tick` 0x8345f8 correction.** The ">120 bpm → rand 95-104" substitution checks
  **`steps_recent_get()` 0x831788 < 30, i.e. steps in the current plus previous minute**, not "steps today" (doc
  04). Substitutions only happen in sleep state 0. In states ≠ 0, bpm > 69 gets one retry (tick reset to 4). At the
  tick-50 timeout `hr_get_bpm` returns the **previous** reading, because state ≠ 2.

### 3.2 Sport mode / `78` frame (confirmed)

- `sport_state` 0x20bc64: 0 off, **1 paused** (0x830b0a), **2 running** (start 0x83092e, resume 0x830b14). Doc 06
  said "2 = paused" (corrected there).
- `78 T St tH tL HR s2 s1 s0 m2 m1 m0 c2 c1 c0 chk`, built by `sport_rt_frame_send` 0x82a002:

| Bytes | Field | Source / unit |
|---|---|---|
| 1 | sport type | 0x20bca6 |
| 2 | St | 1 running (state 2), 2 paused (state 1), 3 stopped (state 0) |
| 3-4 | elapsed s, BE16 | 0x20bcb2 (paused seconds not counted) |
| 5 | HR | bpm when hr state = 2 and 40..220, else 0 |
| 6-8 | steps BE24 | 0x20bccc (types 4/7/8 only, else 0) |
| 9-11 | **distance, metres** BE24 | u16 0x20bcb4 = Σ step distance cm / 100 (types 4/7/8 only) |
| 12-14 | **calories, cal** BE24 | 0x20bcbc = Σ `step_take_calories()`; ÷1000 = kcal (all types) |

- **Where the values come from.** For each step, the step engine (0x84409c) adds two values:
  - a stride value (0x20cc6a, set in 0x8408c0 from a profile byte × 0x26..0x29 / 10000) to the distance
    accumulator 0x20cc6e, which `step_take_distance` 0x843d28 reads;
  - a calorie value to 0x20cc6c, which `step_take_calories` 0x843d38 reads.
- **How the units are known.** From the goal check in `sport_tick` 0x830bf8: distance goal = 0x20bcb4 / 1000 (km),
  or × 0.621371 for miles; calorie goal = 0x20bcbc / 1000 (kcal). Also from the `43` capture (3.4), whose hourly
  fields are the same accumulators scaled by /100 and /10.
- **Frame timing.**
  - One frame per second from `sport_rt_timer_cb` 0x82a0a0.
  - **Plus** one extra at every 10th second from `sport_tick` for types 4/7/8.
  - Plus one for `77 01` while charging.
  - `77 04` stops the 1 s timer itself (`bl 0x136bc` at 0x82c1da), so **no St=3 frame follows a phone-initiated
    stop**. St=3 appears only after an auto-stop (more than 19 799 s, or 120 s off the finger / on the charger).
- **Some workouts are not saved.** A workout shorter than 60 s, or recorded while the time is invalid, is not saved
  (`sport_finalize` 0x8309ec, `cmp #0x3c; blt`).

### 3.3 Workout records (DE5B 41/42, 0x831004) (confirmed)

| TLV | Record off | Meaning / unit |
|---|---|---|
| 01 | +0x00 u32 | start time (UTC+8 epoch, see doc 03 §7) |
| 02 | +0x12 u16 | duration s |
| 03 | +0x14 u16 | distance **m** |
| 04 | +0x1c u32 | calories **cal** (÷1000 = kcal). Doc 03's "×10" was wrong (corrected there) |
| 05 | +0x16 u16 | avg speed = m / s, integer division (usually 0-3) |
| 06 | +0x18 u16 | max speed **cm/s** (max over 10-s windows of distance-cm/10) |
| 07/08/09 | +7/+8/+9 u8 | HR avg / min / max |
| 0d | +0x0a u8 | cadence = steps·60/s |
| 13 | +0x2c u32 | steps |
| 0a/0b/0c | +0x20/+0x24/+0x28 | **never written** (the record is memset at start, and no store reaches 0x20bcc0..0x20bccb) and never sent |
| 16 | +0x0e | paused seconds (formatter only, never sent) |

Doc 03 §6.6 said 0x208c4a was "a wear or feature-enable flag" (corrected there). It is `time_valid` (doc 01).

### 3.4 `43` hourly activity (0x82c36e) (confirmed + capture)

**Request:** `43 daysAgo x firstHour lastHour fmt`. For today the last hour is clamped to the current hour. For past
days it is 23.

**Reply**, one per non-empty hour: `43 YY MM DD (hour·4) idx count calLE16 stepsLE16 distLE16 00 00 chk`.

**Hour entry** (`activity_hour_entry_build` 0x831406):
- steps;
- distance = cm/100 → **m**;
- calories = cal/10. With `fmt` = 1 this is sent raw (**0.01 kcal**). With `fmt` = 0 it is ×10 = cal truncated to
  16 bits, which wraps above 65.535 kcal/h.

**Capture check** (fmt 1; `...094156-overnight.jsonl`, request `43 00 0f 00 5f 01`, reply header `43 f0 07 01`, as in
doc 02): `43 26 11 30 40 01 07 4c 08 77 02 f6 01` = hour 16, entry 1 of 7: 631 steps, 502 m, 21.24 kcal. That is
plausible for one hour. The count byte here is 07. A count byte of `02` belongs to a different, 2-entry reply.

### 3.5 `37` / `39` (confirmed)

**Readers** (stage 2):
- `37` → 0x82c65c → `cmd_37_stress_history` 0x82bd8c → `stress_day_read` 0x834a66 → descriptor 0x845a30
  (0x87b000).
- `39` → 0x82c6a6 → `cmd_39_hrv_history` 0x82bcc0 → `hrv_day_read` 0x834bf6 → 0x845a3c (0x87c000).

**Writers:**
- `stress_auto_tick` 0x834aca (HR user 0x200, every 30 min, 20..65 else rand 30..49) → 0x834a30 → 0x845a30.
- `hrv_auto_tick` (user 0x100, hourly, 30..50 else rand) → 0x834bbc → 0x845a3c.

**Reply:** `37 00 05 1e`, then 4 frames carrying `[daysAgo]` + 48 half-hour values (0/0xff → 0). Capture
`164802-worn-sync`: `37 00 05 1e`, `37 03 … 3c …` (stress 60). This supersedes doc 03's "inferred".

### 3.6 `02`, `3c`, `01` (confirmed)

- **`02`** (0x82b550): no reply at all while charging or when `sys_state` ≠ 3. Otherwise `02 04`/`02 05` turn
  shake-for-photo on and `02 06` turns it off (`gs_set_shake_photo` → 0x20bda6, read only by `gs_app_process`).
  Reply `02 00` for any sub.
- **`3c`** (0x82b588): constant `3c 00 ac 27 80 00 00 08 60 00 48 00 00 00 00 chk`. No state is read.
- **`01`** (0x82a96a): sends `2f <payload size>` first (MTU−3 low byte; 0x14 if < 0x33), then the constant reply
  `01 01 00 00 02 00 00 00 00 01 00 20 00 00 30 chk` (matches every capture). R12 fw 1.00.08 answers
  `01 00 … 20 01 00 30`. The bytes differ per model, so they are feature flags for the vendor app. Nothing in the
  ring reads them back.

### 3.7 MTU and TX queues (confirmed)

- **MTU.** The capture shows `2f f4` on every R09 connect from the Windows host = **MTU 247 negotiated and accepted**
  (0x209e1d = MTU − 3). The field is u8, so stay at or below MTU 255 (doc 07 §16 item 3).
- **TX flush.** `ble_tx_flush` 0x82de78 runs in the BLE task and drains the 6E40 ring first.
  - A failed 6E40 send waits 20 ms and moves on to the DE5B ring.
  - A failed DE5B send waits 20 ms and returns.
  - `cmd6e40_send_queue` kicks once per frame (guard flag `tx_flush_posted` 0x209e58, cleared at flush start;
    `tx_fail_count` 0x209e59).
  - The higher-priority BLE task normally drains between frames, so the 127-slot 6E40 ring is hard to overflow.
- **DE5B queue.** `de5b_send_frame` 0x82df48 queues **all** chunks before its single kick, so the 8-slot overflow is
  deterministic.
  - Payload limit ≤ 7·min(MTU−3,182) − 6 = **134 bytes at MTU 23, 1268 at MTU ≥ 185**.
  - 8 chunks vanish, and more than 8 deliver only the last N mod 8 chunks.
  - The ring's storage is the OTA chunk buffer 0x20aba4.
- **Example.** A 10-workout `42` reply is about 481 bytes: 3 chunks at MTU 247, 25 (corrupted) at MTU 23.

### 3.8 HR ops slot 6, 0x8354dc (confirmed)

The slot's code is `ldr r0,=0x208550; ldrb r0,[r0,#0xa]; cmp r0,#2`. It returns 1/0, meaning "last read was a PPG
block".

No code calls it:
- A scan of every `blx`/`bx rN` site in the image found none that loads the ops pointer `hr_drv_ctx+0x10`.
- The table at 0x845a7c is only stored (0x83597e), never dispatched.
- Slots 6, 8 (0x8354d2) and 10 (0x8354ec) have no callers at all.

The data path calls `hr_process` 0x83557c directly (BL from 0x8359f4). Doc 05's "driver ops.process" is a direct
call.

---

## 4. Corrections to other chapters

*Final merge: every row below is applied in the chapter or CSV named (marked "corrected, doc 13" there), so the
chapters no longer contradict this table.*

| Doc | Claim | Correct |
|---|---|---|
| 00-known.csv | 0x827626 `system_reboot`, 0x8276ac `system_power_off` | swapped: 0x827626 power-off, 0x8276ac reboot (doc 08 was right) |
| 01-boot_os | `rom_clk_get_080b8`, `rom_clk_get_rate_0813a`, `rom_clk_div_set_07c44` | flash_partition_addr_get / size_get / ftl_init (likely) |
| 02-cmd_6e40 §5.5 | `78` c = calories (0x20bcb4), d = distance (0x20bcbc); "one last 78 after a stop" | c = distance m, d = calories cal; St=3 only after an auto-stop |
| 02-cmd_6e40.csv | 0x82b550 `cmd_02_hr_flag`, 0x8332c8 `hr_sensor_flag_set` | shake-for-photo |
| 03-bulk_de5b §4.6/§6.6 | TLV 04 / +0x1c "calories ×10"; 0x208c4a "wear flag"; 37/39 inferred | cal (kcal·1000); time_valid; 37/39 confirmed |
| 04-storage §10 | "factory `a1 9c` (0x827CB0) wipes settings and history, reboots" | 6E40 `9c`; wipe only for `9c 9c`; ends in power-off |
| 04-storage §10 | missing | `a1 01` wipes everything (2.3) |
| 04-storage §10 | naps lost "whenever main sleep or the first half of SpO2 holds a record" | SpO2 is always erased first, so: only when main sleep holds a record |
| 04-storage.csv | `act_state` byte0 "1 = asleep"; `hr_auto_tick` "<30 steps today" | 1 = lockout; steps in current+previous minute |
| 05-hr_spo2 §6.3 | `a1 01` = backup/zero calibration only | plus full wipe first |
| 05-hr_spo2 §3.1 | slot 6 "not a defined function"; ops dispatch | defined (0x8354dc), unreachable; no ops dispatch |
| 06-accel §7 | "paused (0x20bc64 == 2)" | paused = 1, running = 2 |
| 07-ble §17 | Q1, Q2 | Q2 answered (copy scheme, temp bank 0x84e000); Q1 narrowed here (1.4), then solved and proven on the ring |

---

## 5. Symbol de-confliction

The script was run as:

`reconcile_symbols.py symbols out/partition.csv --skip 10-gap4.csv --skip 11-final.csv --exclude-addrs 10-gap4.csv --emit 10-gap4.csv`

It reads 00-known … 10-gap3. The command passes `--skip 11-final.csv` because the script reads every `*.csv` that
is not skipped. Without it, a run today would also read `11-final.csv`.

**Conflict counts.**
- At the time of the run, **755** addresses carried more than one name (636 code/ROM, 119 RAM/data).
- A later recount with 00..10-gap3 gives 753 (634 code/ROM, 119 data). See item 1.

**Bit-0 bug, fixed in the final merge.** The first run reported 790/154 because the script also masked bit 0 of data
addresses. That merged adjacent odd/even bytes. For example, `conn_state` 0x209e15 was put on `gap_dev_state`
0x209e14, and `user_age` 0x208aa5 on the profile byte 0x208aa4.
- The script now strips the Thumb bit (bit 0 of a code address, which marks Thumb code) for code only.
- The [reconciled] block was regenerated. `merge_gap4_comments.py` carried over two hand edits made in the old
  block.
- ApplySymbols.java had the same bit-0 bug for data labels (0x846581 `sleep_window_table`, 0x8461b3
  `hid_report_map_touch`, 0x845353 `led_pat_100ms`). It is fixed as well.

ApplySymbols applies files in name order and the later file wins, so `10-gap4.csv` (last) is the reconciliation
layer. It has three parts:

1. **53 addresses decided by hand** (top of the file): every function in this package plus the conflicts above.
   - Not all 53 are conflicts. Some are this package's own functions, which had only one name. So 53 + 720 = 773
     rows is more than the 755 conflicts.
   - A recount with today's CSVs (by the script's own rules) gives 753 conflicting addresses, 33 of them among the
     hand rows: 33 + 720 = 753.
   - The hand rows also include `chg_int_gpio_reinit` 0x828840 (it calls `chg_int_gpio_init`, pin 0x20 = charger
     INT; not "accel") and `i2c_set_target_addr` 0x834258 (IC_TAR low 10 bits).
2. **720 addresses by rule** (after the fix above). The rules apply in this order:
   1. an explicit correction note wins ("CORRECTED", "renamed from", "mislabelled", "not '…'");
   2. a descriptive name beats a generic one (FUN_/stub_/rom_xxxxx/romapi_xxxx/names ending in an address
      fragment);
   3. the confidence tag (confirmed/verified > likely > inferred > none);
   4. the more detailed comment;
   5. the partition owner;
   6. file order.

   The rule result differs from plain file order at 210 addresses in the original run (191 in the later recount).
   Each row keeps the winning comment and appends `[reconciled from NN; alternatives: name(file) …]`, so nothing is
   lost in the plate comment.

3. **`11-final.csv`** (final merge, applied last):
   - It resolves the same-name-at-two-addresses cases that remained: `__aeabi_f2iz` 0x83eef0 vs `__aeabi_f2uiz`
     0x83ef3c, `minute_of_day` 0x8286a6 vs `sleep_minute_of_day` 0x840edc, `sleep_state_clear` 0x831aae vs
     `sleep_engine_reset` 0x844a80.
   - It names the last five auto-named functions: `_fadd_mag`, `de5b_evt_queue_push_unused`, `cmd_0d_reply_send`,
     `vc30f_mode10_init_stub`, `vc30f_mode10_process_stub`.
   - It removes the stale `crc16_modbus_table` label at 0x8456f6 (the table starts at 0x8456f4).

   `tools/ghidra/scripts/check_symbols.py` lints all CSVs. It reports any conflict whose effective row is not a
   deliberate resolution (0 after the merge).

**Known limits.** The rule cannot judge meaning. Rows such as `spo2_hour_tick` vs `hourly_history_commit` (0x834752)
or `driver_init` vs `app_task_timers_init` (0x826938) keep both names visible for a later hand pass. Re-run the
script after any CSV change. It only appends, so delete the `[reconciled` rows first.

---

## 6. What this means for the app and the firmware work

1. **Never send `a1 01`** (full wipe plus config reset). Never send `9c` (power-off; `9c 9c` also wipes). Treat
   `08 01` as power-off (recovery = charger) and `08 00` as reboot.
2. Decode `78`: bytes 9-11 = metres, bytes 12-14 = cal (÷1000 → kcal). Do not wait for St=3 after your own `77 04`.
3. Decode `43` with `fmt` = 1: cal field ÷100 = kcal, distance in m. Keep sending byte 5 = 1 (fmt 0 wraps at 65.5
   kcal/h).
4. Workout TLV 04 ÷1000 = kcal, TLV 03 = m, TLV 06 = cm/s. TLV 05 is a coarse integer m/s, so compute pace yourself
   from 02/03.
5. Expect automatic-measurement gaps while the ring is off the finger or very still (lockout). Show them as "not
   worn", not as errors.
6. Negotiate MTU 247 (it works). The ring confirms with `2f f4` after `01`. Keep DE5B replies under 1268 bytes.
7. For a modified image on the spare ring:
   - Keep `ctrl_flag` 0x0981, image id 0x2793 and the exact `payload_len`.
   - Never send more bytes than declared in `02`. If that cannot be guaranteed, keep the body ≤ 0x235ad (1.3).
   - Do not touch 0x802000-0x825fff (an app OTA cannot reach it anyway).
   - The +0x174 digest is solved and proven on hardware. Build images with `fwbuild.py` or `build_h1.py` (they
     compute the digest).
   - Check what is installed with a phase-A read or `c0` 0x826174, not with DIS. DIS does not change for most test
     images.
