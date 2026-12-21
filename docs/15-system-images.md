# 15 - The other code on the ring: Bluetooth stack, ROM patch, boot stub, config; and the complete flash map

**In plain words.** The app is only one of several programs stored on the ring. This doc maps every byte of the
ring's 512 KB flash memory and explains the other parts: the Bluetooth software, a patch to the chip's built-in ROM, a
small boot check and the configuration sectors. It also shows how little flash is truly free (about 20.5 KB), and
which areas new code must never touch. For recovery, the main finding is that nothing in flash can switch off the
chip's wired download mode, so a bricked ring can be rewritten if its download pad can be reached. Where that pad
sits on the R09 board is still unknown.

This is static analysis of dumps of the test R09: a full flash dump taken with the vendor image installed, a ROM dump
and a RAM dump (not published). Nothing was executed or emulated, and no ring was contacted for this work.

The main claims were spot-checked against the dumps. These are marked "spot-checked" below.

The full working notes are not published. The scripts were `img_stack_*.py` and `img_patch_*.py`, and they only read
files. This doc does not contain key material or the ring's Bluetooth address.

Labels:
- **confirmed**: seen in code or data at the given address.
- **inferred**: a reasoned guess.

---

## 1. Every byte of the 512 KB flash

The flash is 512 KB, at 0x800000-0x87ffff. **Confirmed:** the ROM patch's write hook refuses writes past 0x880000,
and the layout tables never go beyond it.

This is the canonical flash map. "OTA" means an over-the-air update. "FTL" (flash translation layer) is the ROM's
record store in flash, used for settings and Bluetooth pairing keys. DE5B and 6E40 are the ring's two Bluetooth
channels: DE5B carries bulk data and updates ([doc 03](03-bulk-de5b.md)), 6E40 carries commands
([doc 02](02-cmd-6e40.md)).

| Range | Size | What | Who writes it | Free? |
|---|---|---|---|---|
| 0x800000-0x800fff | 4 KB | System config (SCCD/"FT" block: factory calibration, ADC at 0x8002f2; 1 KB used) | nobody: write-protected by the patch's write hook, the ROM erase check and an MPU region | no (protected) |
| 0x801000-0x801fff | 4 KB | OEM config: image header, config file 0x801400-0x801553 (flash layout, Bluetooth address, ...), FT backup at 0x801900 | the app's `cfg_write_to_flash` (rewrites the sector) | no |
| 0x802000-0x802fff | 4 KB | OTA header (id 0x2790), with the per-image table at 0x802190 | factory only | no |
| 0x803000-0x80cfff | 40 KB | **ROM patch** (id 0x2792), 38 KB used (section 3) | factory only | no; 1.7 KB erased tail |
| 0x80d000-0x80dfff | 4 KB | **Boot stub "secure_boot"** (id 0x2791), 528 bytes (section 4) | factory only | no; 2.5 KB erased tail |
| 0x80e000-0x825fff | 96 KB | **Bluetooth upper stack** (id 0x279a), 91 KB used (section 2) | factory only | no; 3.9 KB erased tail |
| 0x826000-0x847e0b | 135.5 KB | **The app** (id 0x2793), the image the update tool replaces | DE5B OTA, via the bootloader copy | no |
| **0x847e0c-0x849fff** | **8.5 KB** | rest of the app slot, erased | only a bigger app image | **yes, for app code** |
| 0x84a000-0x84dfff | 16 KB | **FTL**: settings, user config, Bluetooth bonding keys ([doc 04](04-storage.md) §2.1) | ROM FTL code (app settings + stack bonds) | no; never touch |
| 0x84e000-0x871fff | 144 KB | OTA temp bank. Today it holds a copy of the installed app | every OTA; DE5B raw-flash commands use 0x850000-0x86ffff | no (reserved) |
| 0x872000-0x873fff | 8 KB | Sport/workout log (erased: no workout saved yet) | app | no (reserved) |
| 0x874000-0x875fff | 8 KB | Activity history ring (2nd half erased until it wraps) | app | no |
| 0x876000-0x876fff | 4 KB | Sleep (secondary + main) | app | no |
| 0x877000-0x877fff | 4 KB | SpO2 history | app | no |
| 0x878000-0x879fff | 8 KB | Heart-rate history ring (2nd half erased until it wraps) | app | no |
| **0x87a000-0x87afff** | **4 KB** | erased; no reference anywhere | nobody | **yes, for data** |
| 0x87b000-0x87dfff | 12 KB | Stress, HRV, temperature history (4 KB each) | app | no |
| **0x87e000-0x87ffff** | **8 KB** | erased; no reference anywhere | nobody | **yes, for data** |

**Snapshot (vendor image).** The table shows the ring running the vendor app. The test images u1 (the vendor app plus
a receive bound on the update path) and h1 (the hardening image, [doc 17](17-hardening.md)) change two rows:
- The app row grows with the installed image. u1 occupies up to 0x847e77 (8,584 B left before 0x84a000). h1 would
  occupy up to 0x847f1f (8,416 B left, [doc 17](17-hardening.md) §2).
- The temp bank holds the image sent last. The bootloader copies it into the app slot; it does not swap the two.

### 1.1 "Truly free" means:

1. erased today, in every dump;
2. nothing points at it: no literal or branch in the app, the ROM (0x0-0x40fff), the ROM patch, the boot stub, the
   Bluetooth stack or the config sectors, and no pointer in the RAM dump;
3. no firmware component erases it as part of its normal work (unlike the temp bank or the history rings).

| Free area | Size | Usable for | How |
|---|---|---|---|
| 0x847e0c-0x849fff | 8,692 B with the vendor image (8,584 B with u1, 8,416 B with h1) | more **app code or constants** | It is part of the app slot, so the only way to fill it is to ship a bigger app image through the normal update. The ROM refuses an app that ends past 0x84a000, so this is a hard ceiling |
| 0x87a000-0x87afff | 4 KB | **data** written by our own code at run time | Erase and write it with the app's existing flash helpers (`flash_erase_sector` 0x829630, `flash_write_raw` 0x829678). It survives updates: the OTA only touches the temp bank and the app slot |
| 0x87e000-0x87ffff | 8 KB | **data**, as above | As above. It is the last 8 KB of flash |

In total that is **8.5 KB for code and 12 KB for data**, about 20.5 KB of the 512 KB.

**Not counted as free:**
- **Erased tails inside the system slots:** 0x80c928-0x80cfff (1.7 KB), 0x80d610-0x80dfff (2.5 KB) and
  0x825040-0x825fff (3.9 KB), plus small gaps in the config sectors. Each one shares a 4 KB sector with code or
  config the ring needs to boot. Erasing that sector would destroy them, and no update path reaches them.
- **Erased parts of the temp bank and the history rings:** they stay erased only until the next update, or until
  the history ring wraps.

**What the free areas could be used for** (roadmap):
- **R8, longer history.** For example, the 12 KB could double the HR ring (8 → 16 KB, which roughly doubles its
  8-15 days) by using 0x87a000 plus 0x87e000. That would need ring code that handles an area in two pieces, or a new
  history ring at 0x87e000 for one metric.
- **R9, raw sensor capture.** A small log for raw data.

Rules for any of this: never touch the FTL 0x84a000-0x84dfff, the temp bank or the config sectors.

---

## 2. The "Bluetooth module": the upper stack image 0x279a (0x80e000, 91 KB)

There is no separate Bluetooth chip. The radio and the low-level link layer (the "controller") are inside the
RTL8762E chip and its mask ROM. This image is the **host** half of Bluetooth LE: it turns the app's requests into
radio traffic.

**What it is (confirmed, spot-checked).** It is Realtek's BLE host stack, "Upperstack", version 1.0.(67+1).0. It has:
- the task `UpperStackTask` (string at 0x810ab8);
- BTIF, GAP, GATT server and client, ATT, SMP (pairing and encryption) and L2CAP;
- HCI wrappers for the LE commands 0x2001-0x204e (HCI is the command interface between the host and the controller);
- about 150 function-name strings.

It runs in place from flash and keeps its own RAM at 0x207400-0x207867.

**How it starts (confirmed, spot-checked).** The app's reset handler stores the stack's entry point in ROM RAM
`[0x2011d4]` (0x80e401 in the RAM dump). The ROM calls it when bit 0 of `[0x2002dc]` is set. So the app starts the
stack, and a broken app means no Bluetooth, even when this image is intact.

**Interfaces.**
- **App → stack (confirmed, spot-checked).** The app's `romapi_*` shims call ROM 0x4926. That jumps through
  `[0x2016ac]` = 0x81b8a9, the stack's API dispatcher. 153 API ids are mapped to handlers (the table is in the
  notes). This answers two open points of [doc 07](07-ble.md):
  - `romapi_3210` sends the client MTU-exchange request;
  - `romapi_3306` sends vendor HCI command 0xFD80 {0, a, b}. That it sets TX power is **inferred**.
- **Stack → app.** Callbacks are registered only at run time (0x207768, 0x2077ac, 0x20772c), so a patch may move app
  functions freely.
- **Stack → ROM.** The stack calls 41 ROM functions directly: OS, heap, logging, AES and raw FTL read/write. Apart
  from its own RAM, it writes only the ROM-owned word 0x2016ac.

**Settings that matter to the app (confirmed, spot-checked in code and the RAM dump):**

MTU is the largest Bluetooth packet the two sides agree to use.

| Setting | Value | Consequence |
|---|---|---|
| Max ATT MTU (0x200312) | **247** | Negotiation takes the smaller of the two sides, never below 23. L2CAP drops ATT packets over 247 bytes. **An MTU above 255 cannot happen, so the app's u8 payload-size bug ([doc 07](07-ble.md) §6.4) can't trigger.** This matches the 247 that Windows negotiated in steps 0-1b (and in every step since) |
| Max connections (0x2002fc) | 1 | set by OEM config item 0x198 |
| Max bonded devices (0x20032f) | 1 | only one phone is remembered |
| GAP param 0x275 | the negotiated MTU (link + 0x16) | |
| GAP param 0x223 | "stack sends the MTU request itself" | the app sets it to 0 |

**Bond storage (confirmed).** A bond is the stored pairing with a phone. The stack keeps it at FTL logical addresses
below 0x400, written with the raw ROM FTL calls (no app offset):
- local name at 0x00, appearance at 0x28, local IRK at 0x2c;
- bond header at 0x64, then one 0xd4-byte record: peer address, local and remote LTK, remote IRK, local and remote
  CSRK, and CCCDs.

IRK, LTK and CSRK are the pairing keys. CCCDs are the phone's notification switches.

This matches the 36 words at 0x064-0x120 that `ftlcheck.py` found.

**Flash writes.** The stack writes only FTL records, through ROM 0x79be, from one call site, 0x81b8a0. It makes no
direct flash erase or write calls.

**Security-relevant findings (addresses only):**
- **A hard-coded 32-byte AES constant at 0x80e748.** Only API 0x0003 uses it (0x80e70c copies it with `adr`, then
  calls the ROM AES routines 0x6926 and 0x68ca, spot-checked). It is a fixed-key challenge-response, and the app
  never calls it. **Audited in [doc 16](16-security.md):** it is Realtek's unused "Vendor Service" handshake, and
  Bluetooth input cannot reach it. The real exposure is the missing access control (unsigned updates, `bf` write,
  `c0`/`cd` reads).
- **The SMP code hex-dumps key material to the trace log** (e.g. 0x822106-0x822a96, 0x823cfe). The app enables
  logging, but the log goes only to the UART log pin, not over BLE.
- **Bond keys sit unencrypted in the FTL (inferred), and the app's unauthenticated `c0` read can reach them.** So
  flash dumps must stay private. The R4 roadmap item (turn `c0` into an allow-list without the FTL) also protects
  the pairing keys.

  **Update:** more routes to the same keys, open without pairing, are confirmed:
  - 6E40 `cd 01` reads memory ([doc 16](16-security.md) §3);
  - DE5B `62` reads every byte of flash;
  - the DE5B receive overflow lets one crafted frame (sent as several GATT writes) make the next update chunk erase
    and write almost any flash sector, the FTL included. Only the write-protected system config 0x800000-0x800fff
    (§1) is out of reach.

  The last two are confirmed in emulation ([doc 16](16-security.md) §3, [doc 17](17-hardening.md) §3).

  Fixes: u1 bounds only the overflow. h1 also gates `cd` and `62` and limits `c0` to an
  allow-list without the FTL ([doc 17](17-hardening.md) §2). Updates stay unsigned until H2
  ([doc 17](17-hardening.md) §8), so a rogue image could still read the keys.
- **Vendor and test HCI commands** (0xFD80/0xFD82, LE test 0x201d-0x201f) are reachable only through API calls.
  Nothing reachable over the air was found.

**Rules for app patches:**
- keep app RAM out of 0x207400-0x207867, and don't touch 0x2016ac, 0x200878-0x200880 or 0x201f94;
- keep the image UUID;
- leave `le_gap_init` at 1 link;
- never call the raw ROM FTL functions with logical addresses below 0x400.

RAM 0x207868-0x207bff (920 B) looks unused. This is **inferred**: check a second RAM dump before using it.

---

## 3. The ROM patch 0x2792 (0x803000, 38 KB), version 1.0.191.27

The ROM patch is code in flash that hooks into the chip's built-in ROM and replaces or extends some of its functions
(see the hooks below).

**How it runs (confirmed).**
1. The ROM's image scan (0x4940 → loader 0x529e) finds it.
2. It **decrypts** flash 0x809404-0x80c913 (AES, key select 1) into RAM 0x203800-0x206d0f. Spot-checked: the flash
   bytes don't decode as code, and the RAM copy decodes as clean Thumb.
3. The boot tail 0x4ed0 jumps to 0x203801.
4. The rest, 0x803400-0x809403, runs in place from flash.

**What it does on start (confirmed).**
- Configures the SWD pins (SWD is the chip's wired debug port).
- Copies its .data/.bss.
- Installs about 130 hook slots in ROM RAM and moves the vector table to RAM.
- Applies the full OEM config.
- Would write the FT backup at 0x801900 and the OCCD backup if they were missing. Both exist on this ring, so it
  writes nothing.

**Hooks:**
- **Flash (confirmed):**
  - read 0x9f52 is replaced, without the length%4 limit;
  - **write 0xa56c refuses offsets below 0x1000 or past the 512 KB end**;
  - erase 0x9fce refuses addresses outside flash;
  - flash query 0xa896 adds one flash type;
  - also flash info 0x81f6 and SPIC clock 0x9cae.
- **Platform (confirmed):** MPU (memory protection unit) region 7 makes the SCCD sector 0x800000-0x800fff
  read-only; NVIC setup, IRQ trampoline, log.
- **Other (inferred):** power management, RF/thermal and many Bluetooth-controller slots, plus an MP vendor-HCI
  command (slot 0x202a18).

**Does it change boot or updates? No (confirmed, spot-checked).**
- The update-path slots 0x201818, 0x201824 (the digest-check hook), 0x201828 and 0x2017e4 are 0 in RAM, and no image
  writes them.
- The boot-time copy from the temp bank to the app slot runs inside 0x4940 *before* the patch starts, so it is pure
  ROM behaviour.
- App update writes to the temp bank pass the new flash bounds checks unchanged.

**So `romcheck.py` and `fakering_ota.py` need no changes.** An optional refinement for the fake ring: refuse writes
below 0x801000 or past 0x880000, and erases outside flash.

**Boot-loop risk (confirmed, 0x8034f8-0x803510, spot-checked).** If the end of the OEM layout is past the end of the
flash, the patch resets the chip with reason 0x16 at every boot. App patches can't cause this. It matters only to
anyone editing the OEM config.

---

## 4. The boot stub 0x2791 (0x80d000, 528 bytes), Realtek "secure_boot"

**Confirmed.** It runs from RAM 0x214000 during the image scan, and it never writes flash. It:
- checks the FT block (SHA-256 over 0x1e0 bytes at 0x800200, falling back to the backup at 0x801900);
- checks the OCCD (absent here);
- sets the ROM key pointers `[0x200110]` and `[0x200114]`, which ROM 0x5082 then uses to decrypt the images that
  follow. Spot-checked: both are set in the RAM dump. The key bytes are not printed anywhere.

The name "secure boot" refers to this key setup and the FT check. **It does not verify the app.** The only check on
the app is a SHA-256 digest, with no signature.

---

## 5. The config sectors

- **0x800000 (system config, "FT"/SCCD).** Factory calibration data, protected three ways (section 1). The
  structure details are in the patch notes.
- **0x801000 (OEM config).** The header, then the config file at 0x801400 (30 entries; [doc 04](04-storage.md) §2.1
  decodes the flash layout part), then the FT backup at 0x801900.
  - **Not protected:** the app's config writer `cfg_write_to_flash` rewrites this sector
    ([doc 04](04-storage.md) §9).
  - An interrupted rewrite would lose the layout entries, and the ROM defaults for them are unknown. So **avoid any
    patch that adds writes to this sector**, and avoid frequent use of the commands that rewrite it (custom MAC or
    name).

---

## 6. Recovery: what is now known

- **UART download ("MP") mode** is a wired mode for rewriting flash. The mask ROM chooses it from the P0_3 pad
  before any flash code runs. **Nothing in flash can disable it (confirmed).** If the pad can be reached, a bricked
  ring can be rewritten.
- **SWD:** the efuse is unprogrammed, and the patch puts P1_0/P1_1 into pin functions 57/56 (confirmed). Reading
  these as SWD_DIO/SWD_CLK comes from public RTL87x2 pin tables (**inferred**, untested). So SWD is probably left
  enabled.
- The physical location of P0_3, P1_0 and P1_1 on the R09 board is still unknown.

---

## 7. Open questions

- Where the ROM defaults (MTU 247, bond count) come from, and the original slot values. ROM data past 0x41000 was
  not read.
- Some API ids (0x0002, 0x0004, 0x0101, 0x0104, 0x0108, 0x38xx, 0x3bxx); FTL 0x3c-0x63; the 0x14-byte bond header;
  what happens to the stored bond when a second phone pairs.
- ROM checks 0x4cdc/0x4c90 (overridden by 0x2791), and the key derivation for key select 1.
- Most Bluetooth-controller, RF and power-management hook names.
- Whether the log UART is wired.
- Where the heap starts ([doc 01](01-boot-os.md) §14, questions 1 and 10): right after `.bss` at 0x20e73c, inside
  RAM dump D, or at 0x210000+, outside it.
