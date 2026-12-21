# 04 - Flash layout, history storage and settings

**In plain words.** This doc maps where the ring keeps everything in its flash memory: the settings, the Bluetooth
pairing keys, and 8-15 days of health history for most types (heart rate, sleep, steps, stress, HRV, temperature;
SpO2 keeps more). It explains how each type of history is stored, how long it lasts before the ring erases it, and
which commands can read it back. Settings reach flash only at the top of each hour or at a clean reboot or power-off,
so a crash before then loses them. When the sensor gets no result, the firmware often stores a made-up value instead. A few commands wipe all
history or rewrite areas that are not power-safe, so an app should never send them in normal use.

Firmware: `RT09CR2_3.00.03_260929.bin` (Colmi R09, Realtek RTL8762E "Bee3", ARMv6-M Thumb).
Address mapping: `address = file_offset - 0x50 + 0x826000`.

Method:
- static analysis of the Ghidra exports (`tools/ghidra/out`);
- a byte scan for flash literals (`tools/flashlits.py`);
- a check against our own BLE (Bluetooth Low Energy) captures: four syncs over two days, phone at UTC-5.

The firmware was never run.

**Applies to:** vendor `3.00.03_260929` and u1. The text describes vendor 3.00.03. u1 and h1 are this project's
modified builds, and neither changes the storage layout ([doc 17 §2](17-hardening.md)). They only use more of the free
tail of the app slot (section 2).

u1 changes one behaviour described here: its DE5B receive bound closes the receive-overflow wipe path (section 10).
DE5B is the ring's bulk data channel ([doc 03](03-bulk-de5b.md)). h1 also refuses
these commands: `9c`, `81`, `c6 6c`, `a1 01`/`a1 06`, `fe`, DE5B `5a 02/04`, DE5B `60`-`63`.

Names match the Ghidra project (`tools/ghidra/out/functions.csv` and `globals.csv`), so a G (go to) search in Ghidra
finds them. The input was the chapter CSV `tools/ghidra/symbols/04-storage.csv`. Where that CSV used another name, the
Ghidra plate comment usually lists it under [reconciled ... alternatives: ...]. Renamed entries keep the old chapter
name in brackets on first use.

Confidence marks:
- **[confirmed]**: read directly from the code, and where possible seen in captures.
- **[likely]**: strongly suggested by the code, but not every path was traced.
- **[inferred]**: a reasonable guess.

---

## 1. Overview [confirmed]

The ring keeps its data in three kinds of storage:

1. **Realtek FTL** (the ROM flash translation layer, physically at 0x84A000-0x84DFFF, section 2.1). The firmware calls
   it through `ftl_load(buf, offset, size)` (`rom_07b1e`) and `ftl_save` (`rom_07b32`). It holds the settings, the
   user config and the Bluetooth bond keys: three small app structures (below), plus the stack's bond record (section
   2.1, [doc 16](16-security.md)):

   | FTL offset | RAM address | Size | Contents |
   |---|---|---|---|
   | 0x000 | `dev_cfg` 0x2089A0 | 0xE4 | Device identity and calibration |
   | 0x200 | `settings_block` 0x208BE4 | 100 | Clock, phone info, battery |
   | 0x400 | `user_cfg` 0x208A84 | 0x160 | User settings: goals, monitors, profile |

2. **Raw history partitions** at 0x872000-0x87DFFF. These are fixed-size circular buffers of one-day records
   ("rings"). The code writes them directly with the ROM flash erase and write calls.

3. **The Realtek OEM config file** at 0x801400. Its signature is **0x8721BEE2**. It holds the Bluetooth address.

**Locking.** The app has three flash helpers: erase (`flash_erase_sector` 0x829630), write (`flash_write`
[flash_write_raw] 0x829678) and explicit read (`flash_read` 0x8296A2). All three take one mutex, `flash_mutex`
(0x208C98), with a 500 ms timeout. If they do not get the mutex, the operation is silently skipped.

Two pieces of code bypass that mutex:
- The history-ring code reads flash **directly through the memory-mapped (XIP) window**. XIP (execute in place) means
  the flash is visible as ordinary memory. Record lookups dereference flash pointers, and the read-modify-write copies
  the sector with `memcpy`.
- `cfg_write_to_flash` (section 9) calls the ROM erase and write directly and does not take the mutex either.

A second mutex, `hist_rmw_mutex` (0x208CA0, 500 ms), guards a 4 KB RAM buffer, `hist_rmw_buf` (0x208CB0). That buffer
holds a sector during a read-modify-write (RMW: read the whole sector, change part of it, erase, write it back).

`app_os_objects_init` (0x827372) creates:
- **three** mutexes: 0x208C98 flash, 0x208C9C I2C bus, 0x208CA0 RMW;
- a semaphore/queue at 0x208C94;
- the `qc_app` task (stack 0xE00, priority 1).

**[confirmed, verifier]**

## 2. Flash map

Terms used in the map: OTA (over-the-air update), MPU (memory protection unit), BLE stack (the Bluetooth Low Energy
software).

| Range | Size | Contents | Confidence |
|---|---|---|---|
| 0x800000-0x800FFF | 4 KB | System config (SCCD/"FT" block: factory calibration, ADC calibration at 0x8002F2, 31 bytes). Write-protected by the ROM patch write hook, the ROM erase check and an MPU region ([doc 15 §1](15-system-images.md)) | confirmed |
| 0x801000-0x801FFF | 4 KB | OEM config sector. Config file at 0x801400 (max 0x400 bytes) | confirmed |
| 0x802000-0x825FFF | 144 KB | ROM-managed: OTA header (image 0x2790) at 0x802000, ROM patch (0x2792) at 0x803000 (40 KB), image 0x2791 at 0x80D000 (4 KB), upper BLE stack (0x279a) at 0x80E000 (96 KB). No app code reads or writes it; a DE5B OTA cannot reach it ([doc 13 §1.5](13-verification.md)). No erased sector (section 2.1) | confirmed |
| 0x826000-0x847E0B | ~136 KB | App image (header 0x826000, code from 0x826400) | confirmed |
| 0x847E0C-0x849FFF | 8.5 KB | **Free: the rest of the app slot**, erased, with the vendor image (8,692 B). With u1 installed the app ends at 0x847E77, leaving 0x847E78-0x849FFF (8,584 B); h1 would end at 0x847F1F and leave 8,416 B ([doc 17 §2](17-hardening.md)). The ROM refuses an app that ends past 0x84A000. Nothing points here | confirmed |
| 0x84A000-0x84DFFF | 16 KB | **FTL** (the settings store behind `ftl_load`/`ftl_save`): 4 pages of 4 KB, one kept erased for garbage collection. Set by the OEM config (cfg+0x290/0x294) and held in the ROM's FTL state (RAM 0x20121C = 0x0184A000). Format and contents in section 2.1 | confirmed |
| 0x84E000-0x871FFF | 144 KB | OTA staging (temp) bank, set by the OEM config (cfg+0x298/0x29c = 0x84E000, 0x24000): the DE5B OTA writes here, the bootloader copies a ready image to 0x826000. It holds a copy of the last installed image; the rest is erased. Vendor image: up to 0x86FE0B (seen in the flash dumps). u1: expected up to 0x86FE77 from its size; not read back | confirmed |
| 0x850000-0x86FFFF | 128 KB | Nominal DE5B `60`-`62` raw-flash area inside the OTA bank. Only the start offset is checked: `60` can erase and `61` can write up to 0x87FFFF, and `62` reads all flash ([doc 17 §3](17-hardening.md); section 10) | confirmed (emulation) |
| 0x872000-0x873FFF | 8 KB | Sport/workout log (2 sectors, ping-pong). Erased on the test R09 (no workout saved yet) | confirmed |
| 0x874000-0x875FFF | 8 KB | Activity history | confirmed |
| 0x876000-0x8767FF | 2 KB | Secondary sleep: naps, valid sleeps of 180 min or less, a second night on the same day (section 4.2) | confirmed |
| 0x876800-0x876FFF | 2 KB | Main sleep | confirmed |
| 0x877000-0x877FFF | 4 KB | SpO2 history | confirmed |
| 0x878000-0x879FFF | 8 KB | Heart-rate history | confirmed |
| 0x87A000-0x87AFFF | 4 KB | **Spare**, erased. No reference in the app, the ROM (0x0-0x40FFF), the ROM patch, the stack image or the OEM config | confirmed (unused today) |
| 0x87B000-0x87BFFF | 4 KB | Stress history | confirmed |
| 0x87C000-0x87CFFF | 4 KB | HRV history | confirmed |
| 0x87D000-0x87DFFF | 4 KB | Temperature history | confirmed |
| 0x87E000-0x87FFFF | 8 KB | **Spare**, erased. No reference anywhere (as for 0x87A000). It is not the FTL, which is at 0x84A000 | confirmed (unused today) |

The flash is most likely 512 KB (0x800000-0x87FFFF). Every 4 KB sector in it is now accounted for (section 2.1).
Activity 0x875000 and heart rate 0x879000 are the second sectors of their rings. They are erased today and get used
when the ring wraps.

### 2.1 What the "unused" areas are (from the test R09 dumps)

Sources: two flash dumps (B), a RAM dump (D) and a ROM dump (C1) of the test R09. They are not published, because the
B and D dumps hold health history and pairing data. Script: `tools/ftlcheck.py`, run as
`python -I ftlcheck.py B/flash_low.bin B/flash_high.bin [D/ram.bin]`.

**The OEM config sets the layout.** Entries cfg+0x280..0x29c of the config file at 0x801400 (section 9) hold the
flash layout the ROM uses. The names below are inferred from the values.

| cfg offset | Value | Meaning |
|---|---|---|
| 0x280 | 0x802000 | OTA bank 0 start (the OTA header) |
| 0x284 | 0x48000 | OTA bank 0 size: 0x802000-0x849FFF, header + patch + stack + app slot |
| 0x288 / 0x28c | 0x84A000 / 0 | OTA bank 1: none (single-bank update) |
| 0x290 / 0x294 | 0x84A000 / 0x4000 | FTL: 16 KB |
| 0x298 / 0x29c | 0x84E000 / 0x24000 | OTA temp bank |

The OTA header's per-image table at 0x802190 agrees:

| Image | Start | Size |
|---|---|---|
| 0x2791 | 0x80D000 | 0x1000 |
| 0x2792 | 0x803000 | 0xA000 |
| 0x2793 (app) | 0x826000 | 0x24000 |
| 0x2794-0x2799 | 0x84A000 | 0 (empty) |
| 0x279a | 0x80E000 | 0x18000 |

**FTL format.** Read from both dumps. Every record passes its check.
- **Page:** 4 KB. It starts with a u16 0x635E, a u8 sequence number, 0x7F, and 4 bytes of page state (`ff03ff7f` once
  the page is full).
- **Record:** 8 bytes: u32 value, u16 logical address, a CRC-8 of those 6 bytes (polynomial 0x07 reflected, init 0xFF,
  final XOR 0xFF), and 0x7F.
- The newest record for an address wins. ROM `0x78ca` searches the current page from its end backwards. The FTL state
  is at RAM 0x201214, with the current page at +2 and the base 0x0184A000 at +8.
- App structures sit at logical 0x400 + their offset. ROM `0x7b1e` adds `((byte 0x2003C7 >> 3) & 7) * 0x400`, which
  is 1 KB on this ring.
- Logical 0x064-0x14B hold the Bluetooth stack's bond record: ring LTK, phone LTK, phone IRK, phone address, CCCDs.
  (LTK is the long-term encryption key, IRK the identity key that resolves private addresses, and a CCCD is a stored
  notification on/off switch.) In the flash dumps the bond record is on page 0x84B000; garbage collection can move it
  to another page. Logical 0x2C (the ring's own IRK) is not stored. Confirmed by `key_inventory.py`
  ([doc 16](16-security.md)). The values are never printed.
- `c0` and DE5B `62` can read the bond record on vendor and u1. h1 refuses `62` and limits `c0` to an allow-list that
  leaves out the FTL ([doc 17 §2](17-hardening.md)).

**Contents vs RAM.**

| Structure | FTL vs the RAM copy |
|---|---|
| `dev_cfg` | 57/57 words equal |
| `user_cfg` | 88/88 words equal |
| `settings_block` | only the clock and battery-time words differ: the RAM dump was taken 36 minutes after the first flash dump |

So section 5 describes the stored data correctly.

**Garbage collection seen on the ring.** At 12:31, pages 0 and 1 were full (511 records each) and pages 2-3 were
erased. By 19:15:
- page 0 had been erased and marked `7f 77`;
- page 1 was closed (state `ff03ff7f`);
- page 2 had started with the 23 values still live from page 0.

206 logical words are in use. Each settings save appends records, so the FTL wears slowly. A page is erased only
after about 511 writes.

**Free flash, in total** (complete 512 KB breakdown in [doc 15 §1](15-system-images.md)):
- 8.5 KB at the end of the app slot (0x847E0C-0x849FFF with the vendor image; 0x847E78-0x849FFF with u1);
- 4 KB at 0x87A000;
- 8 KB at 0x87E000-0x87FFFF.

Nothing in the app, the ROM, the ROM patch, the stack image or the config points at any of them. The two spare
blocks (12 KB) are the obvious place for longer history without touching the FTL or the temp bank.

**Never write into 0x84A000-0x84DFFF.** A patch that overwrote the FTL would lose the device config, the user settings
and the bond keys (pairing data). An unreadable `user_cfg` also erases all history at boot (section 10).

The DE5B 63 layout table at 0x8458F4 holds the u32 values {0x20000, 0x5000, 0x5000, 0x6000, 0x7000, 0x8000, 0x1000}.
They look like resource-region sizes for display products, carried over from shared code. **[inferred]**

## 3. The generic day-record ring [confirmed]

### 3.1 Descriptor (rodata, 12 bytes)

```
struct hist_desc { u32 base; u32 size; u16 erase_unit; u16 rec_size; }
```

| Symbol | Addr | base | size | erase unit | record | records | retention |
|---|---|---|---|---|---|---|---|
| hist_desc_activity | 0x845998 | 0x874000 | 0x2000 | 0x1000 | 0x200 | 16 | 8-15 days |
| hist_desc_sleep | 0x8459A4 | 0x876800 | 0x800 | 0x400 | 0x80 | 16 | 8-15 nights |
| hist_desc_sleep2 | 0x8459B0 | 0x876000 | 0x800 | 0x400 | 0x80 | 16 | 8-15 sessions |
| hist_desc_spo2 | 0x8459EC | 0x877000 | 0x1000 | 0x800 | 0x80 | 32 | 16-31 days |
| hist_desc_hr | 0x8459F8 | 0x878000 | 0x2000 | 0x1000 | 0x200 | 16 | 8-15 days |
| hist_desc_stress | 0x845A30 | 0x87B000 | 0x1000 | 0x800 | 0x100 | 16 | 8-15 days |
| hist_desc_hrv | 0x845A3C | 0x87C000 | 0x1000 | 0x800 | 0x100 | 16 | 8-15 days |
| hist_desc_temp | 0x845A48 | 0x87D000 | 0x1000 | 0x800 | 0x100 | 16 | 8-15 days |

Every record starts with a u32 **key**. For most types the key is the day index: `time_now_s2000 / 86400`, where
`time_now_s2000` is local wall-clock seconds since 2000-01-01. An erased record has key 0xFFFFFFFF.

**Retention.** When the ring is full, the code erases a whole erase unit ahead of the write pointer. Each ring holds 2
erase units, so up to half the ring is lost at once. The guaranteed history is therefore *(records per ring / 2)*
days: 8 days for most types and 16 for SpO2. Just before an erase it can be up to records−1.

These are the limits on the ring itself. The limits an app can reach are lower for some types, because the readers
only accept a few `daysAgo` values (section 7).

### 3.2 RAM cache pointers

| Global | Ring |
|---|---|
| 0x20BD3C | activity |
| 0x20BD40 | sleep |
| 0x20BD44 | sleep2 |
| 0x20C0BC | SpO2 |
| 0x20C0D0 | HR |
| 0x20C0F4 | stress |
| 0x20C0FC | HRV |
| 0x20C110 | temperature |

Each pointer holds the flash address of the last record used.

At boot, `ring_find_last` (0x829982) sets it for the **SpO2, HR, stress, HRV and temperature** rings only (callers
0x834426, 0x83470E, 0x834B94, 0x834D24, 0x834F8C). The scan works like this:
1. Start at the ring base and probe only the first record of each erase unit, until one is used.
2. Walk forward from there.
3. Return the last used record of that contiguous run. Because the ring fills in order, that is the newest record.

If the ring is empty, the pointer is left unchanged. **[confirmed, verifier]**

The activity and sleep cache pointers (0x20BD3C/40/44) are in BSS (zero-initialised RAM). `ring_find_last` does
**not** set them. They start at 0, and the first `ring_find_or_alloc` sets them. This is harmless:
- `ring_find` with a pointer outside the ring starts in the middle of the ring and still walks the whole ring;
- allocation always rescans from the base.

**[confirmed, verifier]**

### 3.3 Algorithms

```
ring_find(desc, cache, key):                      # 0x82993A, read-only, exact match
    if *cache == key: return cache
    p = cache - rec  (or base + size/2 if the cache is not inside the ring)
    walk backwards for up to size bytes, wrapping; return p when *p == key
    return NULL

ring_find_or_alloc(desc, &cache, key):            # 0x8299B8
    if *cache == key: return cache
    scan the whole ring from base: if *p == key return p; remember the first p with *p == 0xFFFFFFFF
    # => a new day always takes the FIRST empty slot counted from base, not "the slot after the cache"
    if none is empty: ring_erase_all(desc); slot = base
    if slot is the last record of its erase unit and the next record (wrapping) is not empty:
        ring_erase_unit(desc, next unit)          # this makes room ahead of time
    cache = slot; return slot

ring_write(desc, &cache, key, offset, data, len): # 0x829892
    slot = ring_find_or_alloc(...)
    if slot.key == 0xFFFFFFFF: flash_write(slot, &key, 4)
    if all target bytes are 0xFF: flash_write(slot+offset, data, len); return
    if the target bytes == data: return
    # otherwise rewrite the sector (lock hist_rmw_mutex, 500 ms):
    read 4 KB sector into hist_rmw_buf; set buf[offset .. end of record] = 0xFF;
    erase sector; write it back; then write data
    # if the mutex is NOT obtained the RMW is skipped but the data is still
    # written on top of the old bytes (flash AND => a corrupted value)   [confirmed, verifier]

ring_erase_unit(desc, addr):                      # 0x829A48
    if erase_unit == 0x1000: flash_erase_sector(addr)
    else: read-modify-write the 4 KB sector, filling the unit with 0xFF

ring_erase_all(desc):                             # 0x82984E
    for each 4 KB step from base over size: if any record in it is used, erase it
```

**Implications [confirmed]:**

- **Write-once slots.** Flash writes only turn bits from 1 to 0, so a slot can be written once per erase cycle.
  Writing a different value into a slot that is already written costs a full 4 KB erase-and-rewrite. The bytes after
  it in that record are cleared back to 0xFF.

- **Bug (ring_erase_all on 0x800-byte rings). [code confirmed, hardware effect inferred; verifier]** The loop steps by
  4 KB while `pos < size`. Each step inspects `0x1000 / rec_size` = 32 records. If any of them is used, it calls
  `flash_erase_sector(base + step)` (ROM `rom_flash_erase(2, addr)` [rom_081a0], 0x81A0). The sleep rings are only
  0x800 bytes, so only one step runs, but that step still inspects 32 records = 4 KB:
  - main sleep (base 0x876800): inspects 0x876800-0x8777FF, i.e. the main sleep ring **and the first half of the SpO2
    ring** (0x877000-0x8777FF), and erases at the unaligned address 0x876800;
  - secondary sleep (base 0x876000): inspects both sleep rings and erases sector 0x876000 (both sleep rings). The
    secondary ring is never passed to ring_erase_all by the erase paths, only by `ring_find_or_alloc` when that ring
    is completely full (which the pre-erase normally prevents).

  What an erase at 0x876800 does depends on the ROM routine. That routine is in the ROM dump but not yet read
  (section 13). Two outcomes are possible:
  - Most likely: a standard SPI-NOR (serial flash chip) sector-erase command ignores address bits 11..0, so
    0x876000-0x876FFF (main **and** secondary sleep) is erased.
  - If the ROM instead rejects unaligned addresses, the main sleep ring is **not** erased at all.

  Either way, the factory-reset and defaults paths do not do what they intend for sleep. They either wipe the naps
  too, or leave the main sleep history in place (per [doc 13 §2.1](13-verification.md)). The SpO2 part of the
  inspection never matters in practice, because every caller runs `history_erase_all` (SpO2 included) first. The
  app's own sub-sector code (`ring_erase_unit`) shows the authors treat `rom_flash_erase(2, a)` as a whole-sector
  erase. So the likely outcome is that both sleep rings are erased, and nothing outside 0x876000-0x876FFF is touched.

- **Power loss.** Power loss in the middle of a read-modify-write loses the whole 4 KB sector. How much history that
  is depends on the type. **[likely]**
  - Stress, HRV, temperature and SpO2: the whole ring is one 4 KB sector, so it is the entire stored history of the
    type (up to 15 days, or 31 SpO2 records).
  - Activity and HR: one half of the ring (8 day records).
  - Sleep: both sleep rings, because they share sector 0x876000.

- **Every sleep store is a read-modify-write. [confirmed, verifier]** `sleep_store_night` [sleep_store_main] and
  `sleep_store_secondary` call `ring_write(..., offset 0, data = 100-byte record including its key)`. The sequence is:
  1. `ring_write` writes the 4-byte key into the fresh slot.
  2. It then finds the target bytes (offset 0) no longer all 0xFF, and the `memcmp` fails.
  3. It erases and rewrites the whole 4 KB sector 0x876000 (holding both sleep rings), then writes the record.

  So each stored sleep session costs one 4 KB erase and carries the power-loss risk above.

## 4. History record formats

**Canonical record layouts.** This section is the single source for the history record formats.
[Doc 03 §6.2-§6.6](03-bulk-de5b.md) keeps verified field tables for its command sections, and this section matches
them. [Doc 06 §5.2 and §6.4](06-accel.md) also keep
copies. If a copy ever differs, re-check the code and fix both.

All offsets are inside one record. Bytes 0-3 are the key.

### 4.1 Activity, 0x874000, record 0x200 [confirmed]

```
+0     u32 key = day
+4     24 x 12-byte hourly entries, entry h = data for hour h (00-23)
         +0 u16 steps
         +2 u16 intensity points (movement count, delta of counter 0x20BD80):
                +1 per accelerometer peak swing > 799, 2 in total if
                > 2999 (doc 06 §4.2, §5.1)            [confirmed]
         +4 u16 distance (raw/100, metres)          [confirmed, doc 13 §3.4]
         +6 u16 calories (raw/10, units of 10 cal)  [confirmed, doc 13 §3.4]
         +8 u8  active minutes: number of minutes in the hour in which the
                step count increased (0x20BD78 is incremented by
                activity_minute_tick 0x8316E8)       [confirmed, verifier]
         +9..11 not written (uninitialised stack bytes)
+0x124 .. 0x1FF unused
```

- `activity_write_hour` (0x8314AE) runs on each hour change. It writes entry h−1 at offset `4 + (h−1)*12`. At hour 0
  it writes entry 23 of the previous day (offset 0x118). Each write sends push `73 04` (a push is a frame the ring
  sends to the phone unprompted, [doc 02 §6](02-cmd-6e40.md)).
- `activity_flush` (0x831636) writes the current hour on power-off or reboot.
- At boot, `activity_restore_today` (0x8318E8) rebuilds today's totals from the stored entries. The step total is
  capped at 99999.

#### 4.1.1 Opcode `43` reply (checked against captures)

The request is `43 <daysAgo> <unused> <startHour> <endHour> <noScale>`. For today, the firmware clamps endHour to the
current hour and fills the current hour live from the RAM accumulators. For past days it forces endHour to 23.

The entries are **hourly**, not 15-minute, whatever older docs called them. The skip rule is
**[confirmed, verifier]**:
- an hour is skipped when its steps are 0xFFFF (never written);
- an hour is skipped when its steps are 0 **and** its calories are 0;
- an hour with 0 steps but non-zero calories is sent.

```
header:  43 F0 <n> <noScale?1:0> 00..   (43 FF ... if there are no entries)
entry i: 43 YY MM DD <hour*4> <i> <n> <cal lo> <cal hi> <steps lo> <steps hi> <dist lo> <dist hi> 00 00 crc
```

- YY, MM, DD are BCD (binary-coded decimal: 0x25 means 25).
- `cal` is multiplied by 10 when `noScale == 0`. That product is truncated to 16 bits, so it overflows above 6553
  stored units.
- The app sends `43 dd 0f 00 5f 01`. Byte 4 = 0x5F is clamped. Byte 5 = 1 means calories arrive unscaled.

Capture check, 1 Dec 09:42 local, `daysAgo = 1`:
- seven entries with indexes 0x3C..0x54, i.e. hours 15..21 on 30 Nov;
- the ring was first set up at 15:31;
- hour 16 shows 631 steps, 502 distance and 2124 calories.

That is 0.80 m per step, so distance is almost certainly **metres**. Calories come to about 3.4 units per step, which
fits units of about 10 cal (0.01 kcal). **[confirmed, [doc 13 §3.4](13-verification.md)]**

DE5B `0x12` (`de5b_12_activity_raw`, 0x82EB4C) returns daysAgo plus the 288 raw entry bytes.

### 4.2 Sleep, main 0x876800 and secondary 0x876000, record 0x80 [confirmed]

The 100-byte record is a copy of the live RAM record `sleep_live_rec` (0x20CE08):

```
+0x00 u32 key              main: day ; secondary: day | 0x00BB0000
+0x04 u8  state            0 none, 1 night in progress, 2 night ended,
                           3 nap in progress, 4 nap ended
+0x05 u8  session count    (sleep blocks merged into this record, >= 1)
+0x06 u16 total minutes
+0x08 u16 deep minutes   (stage type 3)
+0x0A u16 light minutes  (type 2)
+0x0C u16 awake minutes  (type 5)
+0x0E u16 start minute-of-day
+0x10 u16 end minute-of-day
+0x12 u8  HR baseline      (carried night to night, doc 06 §6.3-§6.4)
+0x13 u8  stage count n    (room for 40; NOT enforced: 0x844C80, 0x844D0C and
                           sleep_merge 0x831508 never compare with 40; clamp n
                           to 40 when parsing, doc 03 §6.2)
+0x14 u8  type[40]         0 gap, 2 light, 3 deep, 4 REM, 5 awake
+0x3C u8  minutes[40]
```

How a finished session is stored:
1. `sleep_store_night` [sleep_store_main] (0x8315F4) checks for a main record under today's day index. It stores the
   session under the key held in the live record itself (normally the wake-up day).
2. If a main record already exists for that day, the session goes to the secondary ring instead
   (`sleep_store_secondary`, 0x8315AE).
3. If a secondary record exists too, `sleep_merge` (0x831508) appends the new session to it. It fills the gap with
   type-0 entries of at most 255 minutes each.

`sleep_merge` adds the total and the session count but **not** the deep, light or awake minutes. Recompute those from
the stage list ([doc 03 §6.2](03-bulk-de5b.md)).

**Which ring a session lands in** ([doc 06 §6.6](06-accel.md), likely):
- A valid sleep (at least 120 min, or 60-119 min with the HR-low flag) of 180 minutes or less closes as state 4 and
  always goes to the secondary ring.
- A second night on the same day also goes to the secondary ring.
- The main ring receives state-2 sessions: valid sleeps over 180 min, plus nights that failed the validity test.
- So short real nights appear only in the `3e` nap data (DE5B `27`, byte 2 = 1).

Stage type 4 = REM **[confirmed, [doc 06 §6.4](06-accel.md)]**. It has no summary field. Light, deep and REM are
generated randomly, not measured ([doc 06 §6.5](06-accel.md)).

DE5B `0x27` (`de5b_27_sleep`, 0x82EFCA) returns only days 0..6 (the request is capped at 6). Byte 2 = 1 also sends
`0x3E` blocks from the secondary ring. Payload layout:

```
<nDays> { <daysAgo> <len = 2n+4> <start u16 LE> <end u16 LE> (<type> <minutes>) x n }...
```

Capture check, 1 Dec: `01 | 00 28 | 37 00 | D1 01 | 02 0F 03 27 ...` means start 00:55 and end 07:45 (465 − 55 = 410
min). The 18 stage pairs also add up to 410 minutes. An empty reply is `bc 27 01 00 .. .. 00`, i.e. nDays = 0.

DE5B `0x11` returns the raw main record for any stored night ([doc 03 §4.1](03-bulk-de5b.md)).
`sleep_week_summary` (0x831870) has no callers.

### 4.3 SpO2, 0x877000, record 0x80 [confirmed]

- Layout: `+0 key = day`, then `+4` 24 × (u8 max, u8 min), 48 bytes in total.
- Max comes first. `spo2_flush_hour` writes `spo2_hour_max` 0x20C0C4 and `spo2_hour_min` 0x20C0C5 as one 2-byte pair,
  and the reader 0x83444A fills the current hour the same way ([doc 03 §6.4](03-bulk-de5b.md)).
- `spo2_flush_hour` (0x834514) writes at `hour*2 + 4` at minute 0, through `spo2_hour_tick`.
- Measurements start at minute :32 each hour (`spo2_auto_start`, 0x8343DC).
- `spo2_read_day` (0x83444A) turns 0xFF into 0 and fills the current hour from RAM.
- DE5B `0x2A` (0x8344C4) caps the request at **2 days ago**. It returns one block per day, newest last:
  `<daysAgo> <48 bytes>`.

Capture check, 1 Dec: two blocks, daysAgo 1 then 0. Day 1 has data in hours 16-21 (for example 99/99 and 96/96); day
0 in hours 0-9. The hour index is local time.

### 4.4 Heart rate, 0x878000, record 0x200 [confirmed]

- Layout: `+0 key = day`, then `+4` 288 × u8 bpm, one per 5-minute slot. The slot is `seconds_of_day / 300`, in local
  time.
- `hr_hist_write` (0x834558) accepts only values 10..190. Each write sends push `73 01`.
- `hr_hist_read_day` (0x834596) zeroes any value outside 40..220.

Opcode `15` (`cmd_15_hr_history` [cmd_15_hr_hist], 0x82C29C):

```
request: 15 <u32 ts LE>                 ts = local wall clock encoded as unix seconds
         day = (ts - 946684800) / 86400  (unix_to_y2k_seconds, 0x827AFC)
reply:   15 00 18 05 ...                (0x18 = 24 = total packets including this header; 0x05 = 5-minute interval)
         15 01 <ts echo 4> <slot 0..8>
         15 02..17 <13 slots each>      23 data packets, 4 + 288 = 292 bytes (packet 0x17 carries the last 6)
not found: 15 FF
```

A request timestamp of 0 means day 0 (2000-01-01). Any value ≤ 946684800 maps to day 0. **[confirmed, verifier]**

Capture check:
- For today the app sends the current local wall clock encoded as unix. Example: 0x6B0DA8CF = 2026-11-30 16:48:15,
  sent at 21:48:16Z from a UTC-5 phone.
- For earlier days it sends local midnight. Example: 0x6B0B6B00 = 2026-11-29 00:00.
- The ring echoed the timestamp in packet 01 and returned exactly the 30 Nov record.
- The slot index matches local time: data in slots 194-201 = 16:10-16:45 local, synced at 16:48.

**The opcode-15 conversion is correct, and the app needs no offset.** The constant is 0x386D4380 = 946684800. There
is no 8-hour offset here; section 8.3 shows where that offset really is.

### 4.5 Stress, HRV and temperature, records 0x100 [confirmed]

All three use `+0 key = day`, then `+4` 48 × u8, one per 30-minute slot (`minute_of_day / 30`).

| Type | Writer | Push | Measured when | Reader |
|---|---|---|---|---|
| Stress 0x87B000 | `stress_hist_write` 0x834A30 | 73 2C | every 30 min | `stress_day_read` [stress_read_day] 0x834A66 |
| HRV 0x87C000 | `hrv_hist_write` 0x834BBC | 73 2B | hourly at :00, so only even slots are filled | `hrv_day_read` [hrv_read_day] 0x834BF6 (0xFF/0 → 0) |
| Temp 0x87D000 | `temp_hist_write` 0x834DF0 | 73 27 | every 30 min | `temp_read_day` 0x834E58 |

All three writers skip a value of 0. The check is on the value, not on the day index. **[confirmed, verifier]**

**Temperature encoding** (`temp_encode`, 0x834EAA; it is the encoder, not a decoder). **[confirmed, verifier]**
- For a raw reading in 0.1 °C units in 201..449, `stored = (raw + 56) & 0xFF`, which equals `raw − 200`.
- Any other raw value gives 0, and 0 is never written.
- The firmware has no decoder. The app decodes `°C = (stored + 200) / 10` = `stored/10 + 20`.
- Example: 0x9E → 35.8 °C, 0xA8 → 36.8 °C (seen in captures).

Replies:
- Opcodes `37` (stress) and `39` (HRV) take `<daysAgo>` and serve any stored day. The format is `X 00 05 1E`, then
  packets `X 01..04` carrying `<daysAgo> + 48 bytes` in 13-byte chunks (`send_48slot_day`, 0x82BC6E). Not found:
  `X FF`.
- DE5B `0x25` (temperature) accepts days up to 7. Request at most 6: 7 can wrap the TX ring (the 8-slot DE5B
  transmit queue) and return nothing ([doc 03 §4.3](03-bulk-de5b.md)). **[confirmed, verifier]**
  - Each day is sent as a **separate** DE5B `25` message, oldest first: `<daysAgo> 1E <48 bytes>`.
  - Past days with no record are skipped.
  - The last message is always day 0: `00 1E <48 bytes>`, or just `00 1E` when today has no record.
  - When no day in the window has data, the only reply is `00 1E`.
  - Captures show exactly this: one message for day 1, then one for day 0.

In the 1 Dec captures:
- the HRV reply shows values only in even slots, which confirms hourly measurement;
- stress slot 33 holds 60 at 16:30;
- all slot indexes are local time.

### 4.6 Sport/workout log, 0x872000-0x873FFF [confirmed]

- Two 4 KB sectors. Each holds 16 slots of 0x100 bytes; only the first 0x80 bytes are used.
- Indices: `sport_log_sector` 0x20BD35, `sport_log_offset` 0x20BD36, `sport_log_count` 0x20BD38 (capped at 10).
- When a sector fills, the log switches to the other sector and erases it first. The readers walk back at most 10
  records.

```
+0x00 u32 start time = time_now_unix_cn() + 3   (UTC+8 "unix"; see 8.3)
+0x04 u16 magic 0x1951 (slot in use)
+0x06 u8  sport type
+0x07 u8  average HR (samples outside 40..220 do not count)
+0x08 u8  min HR
+0x09 u8  max HR
+0x0A u8  average cadence = steps x 60 / duration (step-counting types only)
+0x0C u16 HR sample interval, seconds (1, doubled each time the buffer fills)
+0x0E u16 paused seconds
+0x10 u16 elapsed second at which HR first locked
+0x12 s16 duration, seconds
+0x14 u16 distance, metres
+0x16 u16 average speed = (+0x14) / (+0x12), integer
+0x18 u16 max speed, cm/s
+0x1C u32 calories, cal (/1000 = kcal)
+0x20 .. +0x2B   never written (always 0) and not sent
+0x2C u32 steps
+0x30 u8[80] HR samples, bpm (resampled by 0x83112C)
```

Layout and units are confirmed ([doc 13 §3.3](13-verification.md)). The field table matches
[doc 03 §6.6](03-bulk-de5b.md).

- At boot, `sport_log_init` (0x831342) scans both sectors for magic 0x1951 to restore the sector, offset and count. If
  it finds no empty slot after a valid run, it resets the log. **[confirmed, verifier]**
- A workout is saved only if it lasts at least 60 s and the clock is valid (`sport_finalize`, 0x8309EC). If the stored
  start time is below 0x25980600 (the clock was not set at start), finalize recomputes it as
  `now_cn − paused − duration + 3`. **[confirmed, verifier]**
- Saving sends push `73 07`.
- Opcode `77` sub 1 and sub 6 replies echo the start time of the running session. Stored workouts are read with DE5B
  `41` and `43` (section 7).

## 5. FTL structures

### 5.1 `dev_cfg`, FTL 0x000, 0xE4 bytes, version byte 4 [confirmed unless marked]

| Off | Field | Source |
|---|---|---|
| +0x00 | version (4) | |
| +0x04 | unknown (Ghidra `dev_cfg_phone_type`; 2 → `9b 88`) | none in this image (factory value; read by `9b` via 0x827B4C and by `sys_mode_get` 0x828384) |
| +0x18 / +0x1C | used by adv_data_build | |
| +0x20 | MAC (6) | opcode 81 |
| +0x26 | custom-name flag (0xA5 − (sub>>4)) | `save_adv_name` |
| +0x27 | name text, two chunks (second at +0x33) | `save_adv_name` |
| +0x3E / 40 / 42 | u16 PS (ambient) calibration min / max / diff (`a1_cal_ps` 0x2089DE, written by `a1_cal_ps_update` 0x83416A) [confirmed, [doc 05 §4.3](05-hr-spo2.md)] | `a1 01` / `a1 06` session |
| +0x48 / 4C / 50 | u32 slot-2 calibration min / max / diff (`a1_cal_s2` 0x2089E8, written by `a1_cal_s2_update` 0x834128) [confirmed, [doc 05 §4.3](05-hr-spo2.md)] | `a1 01` / `a1 06` session |
| +0x60 | flag "MAC set by 81" | |
| +0x62 | `vc_led_cal`, 16 bytes: LED-current calibration result (`vc_led_current_calibrate` 0x835FEE via `vc_cal_save16` 0x835014) [likely, [doc 05 §3.6](05-hr-spo2.md)] | VC30F driver |
| +0x74 | u16 raw NTC temperature x10 at the end of an `a1` session (`a1_temp_cal_raw`, written by `raw_stream_tick` 0x827E46, never read) | `a1` session end |
| +0x76 | u16 temperature calibration target x10 (`a1_temp_cal_target`) | `a1 07` |
| +0x78 | u16 temperature offset = target − raw (`a1_temp_cal_offset`); not read outside the `a1` code, so not applied to readings [likely, [doc 05 §6.3](05-hr-spo2.md)] | `a1 07`, read back by `a1 08` |
| +0x7A | override hardware string (20) | DE5B 5A |
| +0x8E | override firmware prefix (16) | DE5B 5A |
| +0x9E | override firmware version (16) | DE5B 5A |
| +0xAE | override date (8) | DE5B 5A |
| +0xB6 | override advertised name (24) | DE5B 5A |
| +0xCE | override MAC (6) | DE5B 5A |
| +0xD4 | override item 7 | DE5B 5A |
| +0xD5 / D6 | 2-bit valid flags per item | DE5B 5A |

- Functions: load `dev_cfg_load` (0x8297AC), save 0x829798, invalidate 0x8297D0. Only `c6 6c` invalidates it.
- If either calibration diff (+0x42 or +0x50) is 0, opcode `69` replies `69 t 02` ([doc 05 §6.1](05-hr-spo2.md)).
- `a1 01` / `a1 06` zero both calibration triplets and restore them from a backup if the session times out
  ([doc 05 §6.3](05-hr-spo2.md)).
- `c6 6c` invalidates the whole dev_cfg, all calibration included.
- MAC choice at boot (gap_bond_setup), in order of preference:
  1. the DE5B 5A override;
  2. the opcode-81 MAC;
  3. the eFuse MAC (burned into the chip) reversed.

  If the result differs from the config file, the firmware rewrites 0x801400 and resets with reason 0xD0.

### 5.2 `settings_block`, FTL 0x200, 100 bytes, magic 0xA1B2C3E5 [confirmed unless marked]

| Off | Field |
|---|---|
| +0x00 | magic 0xA1B2C3E5 |
| +0x04 | `sys_time_s2000`: local seconds since 2000 at the time base |
| +0x08 | `sys_rtc_snapshot`: RTC (real-time clock) counter at that moment |
| +0x0C | last battery % [likely] |
| +0x0D | time-valid flag (copied to `time_valid_flag` [sys_time_valid] 0x208C4A at boot) |
| +0x10 | u16 magic 0xA6C5 [likely] |
| +0x12 | phone mode (opcode 04 byte 1) [likely] |
| +0x13 | connection state [likely] |
| +0x14 | phone model, 12 bytes [likely] |
| +0x20 | connection parameters, 4 bytes, from tables 0x845914 / 0x845930 [likely] |

Just past the block, RAM-only:
- `sys_state` 0x208C48: 0 at boot, 3 = running, 1 = powering off, 5 = factory reset in progress
  ([doc 01 §5.1](01-boot-os.md));
- `time_valid_flag` 0x208C4A.

The block is saved at:
- boot, if it is invalid (`settings_block_init`, 0x826904);
- the first set-time after the time became invalid (opcode 01; later syncs do not save, doc 01 §7.1);
- system reboot, power-off and factory reset;
- the end of an OTA;
- the moment the battery reaches 0.

**After a planned reboot or power-off the clock comes back** as the time saved just before it, minus the seconds since
the last whole minute, plus about 1-2 s. The saved RTC snapshot is not used: at boot `rtc_rebase` 0x827948 overwrites
it, and no RTC delta is added.

Other cases:
- After an unplanned reset (watchdog, fault, brown-out) the clock falls back to the last save point and still reports
  itself valid ([doc 01 §7.3](01-boot-os.md)).
- After a factory reset the time is cleared and the time-valid flag is 0. Until the app sends opcode 01, nothing is
  measured.

### 5.3 `user_cfg`, FTL 0x400, 0x160 bytes, version byte 5 [confirmed unless marked]

| RAM | Field | Default | Set by |
|---|---|---|---|
| 0x208A84 | version | 5 | |
| 0x208A86 | b0 time format, b2 imperial, b4 time ever set | 0xCA | `0A` bytes 2/3; b4 by `01` |
| 0x208A94 | step goal u32 | 5000 | `21` (u24, only applied if ≥ 100) |
| 0x208A98 | calorie goal u32 | 300000 | `21` |
| 0x208A9C | distance goal u32 | 3000 | `21` |
| 0x208AA0 | sport minutes goal u16 | 120 | `21` |
| 0x208AA2 | sleep minutes goal u16 | 480 | `21` |
| 0x208AA4..A7 | gender, age, height cm, weight kg | 0, 30, 170, 65 | `0A` bytes 4-7 (only if byte 6 ≠ 0) |
| 0x208AA8 | u32 unknown | 0x00965582 | |
| 0x208AAC | byte 7 of set-time [likely] | | `01` |
| 0x208AB0 | **auto-HR interval (min)** | 30 | `16` (0/0xFF → 30) |
| 0x208AB1 | **monitor bits**: b0 HR, b1 SpO2, b2 stress, b3 HRV, b4 temp, b6-7 field19 | 0x40 (all monitors off) | `16`, `2C`, `36`, `38`, `3A`, `19` |
| 0x208AB2 | SpO2 interval byte (stored, never used) | 30 | `2C` byte 3 |
| 0x208AB6 / B7 / B8 / BA | unknown | 0xFB / 2 / 0 / 0 | |
| 0x208ACC[24] | per-hour active-minute counters: `activity_minute_tick` adds 1 at index `(hour+23)%24` in every minute in which steps increased; cleared at 00:00 [confirmed, verifier] | | |
| 0x208AE8 | `7B` sub-1 value | 3000 | `7B` |
| 0x208AEC b1-2 | `7B` bits | | `7B` |
| 0x208AED | `3B` value 1..30 | 1 | `3B` |
| 0x208AEE | u16 | | `60` / `61` |
| 0x208AF0 | 12-byte bind ID | | `7C` (stored only) |
| 0x208AFC.. | `7B` subs 2/4/5 data | | `7B` |
| 0x208B48 | `3B` enable | 0 | `3B` |
| 0x208B5E / B60 | blood-sugar profile value / its "set" flag. Not set by `user_cfg_defaults`: `blood_sugar_profile_default` (0x834DD2) writes 70 / 0 when 0x208B60 is 0xFF. Used by the synthetic blood-sugar calculation 0x834D64 [confirmed, verifier] | 70 / 0 (lazy) | |

Defaults (`user_cfg_defaults`, 0x82754A):

```
memset(user_cfg, 0xFF, 0x160); version = 5; apply the defaults above
user_cfg_save()
history_erase_all(); activity_sleep_erase_all()   # every history ring is erased
```

**When settings reach flash [confirmed]:**
- `user_cfg_save_if_changed` (0x82973E) runs at minute 0 of each hour, and only while the clock is valid.
- It also runs at a clean reboot or power-off, again only if the clock is valid.
- A settings write is **not** saved at once. A crash, brown-out or flat battery before the top of the hour loses it.
- On the next boot the old value, or the defaults, come back. If the version byte is not 5, the defaults are applied
  **and all history is erased**.

On this build the `16` command takes 3 bytes, `16 02 <enable> <interval>`. The 16-byte R09 form is not needed.

## 6. Measurement scheduler [confirmed]

`minute_scheduler` [minute_tick] (0x8271B2) runs on each whole minute. Its jobs have different conditions:
- The measurement starts run only while the time is valid and `sys_state == 3`.
- The hourly flush (`spo2_flush_hour`, `user_cfg_save_if_changed`) needs only a valid time.
- `activity_minute_tick` runs whenever the time is valid.
- `midnight_rollover` runs at every 00:00 boundary.

Auto-HR and SpO2 also re-check their enable bits (0x208AB1 b0 / b1), the valid clock and `sys_state`. They are
skipped while charging (`is_charging`, 0x828DAE) or while the sleep-state byte 0x20BD48 is 1.

The interval test uses absolute seconds since 2000. So an interval that does not divide 1440 drifts against the clock
from day to day. **[confirmed, verifier]**

| When | Action | Hr-user mask |
|---|---|---|
| `secs % (interval*60) == 0` | auto HR (`hr_auto_start` 0x834694), 1 s ticks | 0x10 |
| minute :32 | SpO2 | 0x80 |
| minute :00 | HRV | 0x100 |
| minute :00 / :30 | stress | 0x200 |
| minute :00 / :30 | temperature | 0x1000 |
| minute :00 | flush the SpO2 hour, write the activity hour, `user_cfg_save_if_changed` | |
| 00:00 | `midnight_rollover` 0x8275F6 | |

### 6.1 Substituted values (the firmware makes up readings) [confirmed]

| Type | Condition | Value written instead |
|---|---|---|
| HR | measured < 40 (includes 0 = no result) **and sleep-state byte 0x20BD48 == 0** | `rand()%10 + 40` (40-49) |
| HR | measured > 120, fewer than 30 steps in the current plus previous minute (`steps_recent_get` 0x831788, not steps today; [doc 13 §3.1](13-verification.md)), sport state ≠ 2, sleep-state byte == 0 | `rand()%10 + 95` (95-104) |
| Stress | 0 (no result by tick 51), or outside 20..65 | `rand()%20 + 30` (30-49) |
| HRV | 0 (no result by tick 60), or outside 30..50 | `rand()%20 + 30` (30-49) |
| Temperature | no reading by tick 50 | raw 360 or 361 (36.0/36.1 °C) |

**How the 1 s measurement ticks work** (`hr_auto_tick` 0x8345F8, `stress_auto_tick` 0x834ACA, `hrv_auto_tick`
0x834C54, `meas_temp_tick` [temp_auto_tick] 0x834EC8). **[confirmed, verifier]**
- The first window is ticks 4-14 for HR, 4-50 for stress and HRV, and 4-9 for temperature.
- If the wear flag (`hr_is_worn` 0x835990) shows "not worn" during that window, the measurement stops and **nothing
  is written**.
- After that window there is no wear check any more. HR waits until the module reports "done" or tick 50, and then
  stores whatever value it has. So a measurement that started on the finger and then got no result is stored as a
  substituted value.
- While the sleep-state byte is not 0, HR is stored as measured, with one retry if it is above 69.

Stored data cannot tell real readings from substituted ones. The captured HRV values on 1 Dec were 31-49 in every
hour. That fits substitution, but it also fits genuine in-range values, which pass through unchanged (30..50). Treat
HRV as unreliable. The captured stress values include 51 and 64, which are genuine pass-through values.

## 7. Read windows the app can actually use [confirmed]

| Data | Command | Days reachable | Device keeps |
|---|---|---|---|
| Activity (hourly) | `43 <daysAgo>`; DE5B `12 <daysAgo>` (raw, adds active minutes) | any stored day | 8-15 |
| HR (5 min) | `15 <ts>` | any stored day | 8-15 |
| Stress | `37 <daysAgo>` | any stored day | 8-15 |
| HRV | `39 <daysAgo>` | any stored day | 8-15 |
| SpO2 | DE5B `2A` | **0-2 only** | 16-31 |
| Sleep (main) | DE5B `27` (summary and stages), days 0-6; DE5B `11 <daysAgo>` (raw 100-byte record), any stored night ([doc 03 §4.1](03-bulk-de5b.md)) | 0-6 with `27`; any stored night with `11` | 8-15 |
| Naps (secondary ring) | DE5B `27` with byte 2 = 1 (`3e` frame) | 0-6 | 8-15 |
| Temperature | DE5B `25` | 0-6 safe (7 can overflow the TX ring, [doc 03 §4.3](03-bulk-de5b.md)) | 8-15 |
| Workouts | DE5B `41` (list, 10 newest) and DE5B `43` (HR samples), [doc 03 §4.6-4.7](03-bulk-de5b.md); `77 01`/`77 06` only echo the running session's start time | last 10 | 10 readable (32 slots) |

## 8. Time handling

### 8.1 Clock [confirmed]
- Opcode `01` sets BCD **local** time. The clock is seconds since 2000-01-01 with no timezone.
- `day_index` = s2000 / 86400; `minute_of_day` = (s2000 % 86400) / 60.
- Every history key and slot index is therefore in **local** time. Captures confirm this for the HR, stress, HRV, SpO2
  and activity slot indexes.

### 8.2 Opcode 15 [confirmed]
`ts − 946684800` → days. The app's "local wall clock as unix" timestamps work as they are.

### 8.3 Built-in UTC+8 offset [confirmed]
`time_now_unix_cn` (0x827AF0) returns `s2000 + 946656000`. That is 0x386CD300, which is 946684800 − 28800.

Only the sport log uses it. `sport_start` and `sport_finalize` store this value as the start time, and `sport_log_list`
converts it back. So the workout timestamps the ring sends (DE5B `41` TLV 01, opcode 77, push 73 07) are "unix"
values that are correct only for a UTC+8 phone. TLV means a type-length-value field.

To recover local wall-clock time:

```
local_wall_as_unix = ts_from_ring + 28800
```

Treat the result as a naive local time.

## 9. The OEM config file at 0x801400 [confirmed]

```
+0  u32 signature 0x8721BEE2      (cfg_check_signature 0x8406E8)
+4  u16 payload length
+6  items: { u16 offset; u8 len; u8 data[len]; u8 mask[len]; } ...  (max 32 items)
    BD address item: offset 0x0033, len 6, mask FF x 6
```

Functions:
- `cfg_find_item` 0x840BA4;
- `cfg_add_item` 0x8409BC (updates in place or appends);
- `cfg_set_bdaddr` 0x84052C (logs "Ready to update MAC!");
- `cfg_get_bdaddr` 0x844190.

`cfg_write_to_flash` (0x840738) works like this:
1. back up 0x801000-0x8013FF and 0x801800-0x801FFF;
2. unlock block protection;
3. erase sector 0x801000;
4. write the three parts back;
5. restore protection.

**This is not power-safe.** Losing power between the erase and the write leaves the whole sector 0x801000-0x801FFF
blank. That loses:
- the BT address item;
- the flash-layout entries cfg+0x280..0x29C, which tell the ROM where the FTL and the OTA temp bank are (section 2.1);
- the FT backup at 0x801900.

The ROM defaults for the layout entries are unknown ([doc 15 §5](15-system-images.md)), so the effect on settings,
updates and boot is unknown. Treat it as a possible brick. Recovery options are in [doc 15 §6](15-system-images.md).
The ROM patch would recreate a missing FT backup at the next boot ([doc 15 §3](15-system-images.md)).

Only MAC changes trigger the rewrite: opcode `81`, DE5B `5A` item 2, or a mismatch at boot.

## 10. Erase, reset and wipe paths [confirmed]

Commands marked 6E40 go over the ring's main command channel ([doc 02](02-cmd-6e40.md)).

| Trigger | Effect |
|---|---|
| `ff 66 66` (`factory_reset_wipe` 0x8276CE) | Stops modules, invalidates user_cfg, sets sys_state = 5 and clears time and time-valid, saves settings_block, erases every history ring and the sport log, reboots after 1 s (reason 0xD3). Keeps dev_cfg (name, calibration, MAC) and the phone model. |
| `ff 66 66 66` | As above, and also zeroes settings_block in RAM. |
| `c6 6c` | As above, plus invalidates dev_cfg and zeroes FTL 0x200, reboots after 2 s. Loses the custom name, opcode-81 MAC, calibration and overrides. |
| 6E40 `9c 9c` (`cmd_9c_poweroff_wipe` 0x827CB0) | Per [doc 13 §2.2](13-verification.md): invalidates user_cfg, wipes all history and the sport log, clears the saved clock, then **powers off** (ship mode; recovery = put on the charger). A plain `9c` (any other byte 1) powers off without the wipe. On the charger the power-off returns at once, so only the wipe happens. It is not `a1 9c` and not a reboot. |
| 6E40 `a1 01` (off the charger) | Per [doc 13 §2.3](13-verification.md): invalidates user_cfg, erases **all** health history and the sport log, clears the saved clock, then starts the HR calibration session. The next boot sees the invalid user_cfg and erases history again. `a1 06` is the same session without the wipe. |
| DE5B `60` (`de5b_cmd60_flash_erase` 0x82EAAA) | Erases 4 KB sectors from 0x850000+start while below 0x850000+end. Only start (< 0x20000) is checked, so one request can erase up to 0x87FFFF: every history ring and the sport log (confirmed in emulation, [doc 17 §3](17-hardening.md)). Open on vendor and u1; refused by h1. |
| DE5B `61` (`de5b_cmd61_flash_write` 0x82EA44) | Copies up to 64 KB of RAM into flash from 0x850000+offset (`len` is not checked), so writes can run past 0x872000 and corrupt history. That the ROM write hook accepts this is inferred (`h1_de5b_design.md` §4). Open on vendor and u1; refused by h1. |
| DE5B receive overflow (`de5b_rx_write` [de5b_rx_fragment] 0x82E252) | Forged update counters let the next `03` erase or write any flash sector: the FTL (settings, bond keys), the OEM config, the app header ([doc 17 §3](17-hardening.md)). Open on vendor; **closed by u1**. |
| 6E40 `fe` (`cmd_fe_demo_sleep` 0x844248) | Wipes the in-progress sleep record, then saves a fake random sleep through `sleep_store_night` (night store, or the nap store if today already has a night; [doc 06 §6.6-6.7](06-accel.md)). Open on vendor and u1; refused by h1. |
| user_cfg version ≠ 5 at boot (first boot, corruption, interrupted FTL write) | Defaults are applied **and all history is erased**. |
| `7c` stage-2 handler (0x82C51A) | Would reset defaults when the bind ID changes, but it is unreachable in this build. |

Erase helpers:
- `history_erase_all` (0x834766) erases the HR, SpO2, stress, HRV and temperature rings.
- `activity_sleep_erase_all` (0x831AC0) erases the activity and main sleep rings and clears RAM 0x20BD48 (0x40) and
  0x20BD88 (0x18).
- `sport_log_reset` (0x83107C) erases the sport log.

**What happens to the naps.** The secondary sleep ring is **not** in either erase list. **[confirmed]** But the
`ring_erase_all` bug (section 3.3) turns the main-sleep erase into an erase at the unaligned address 0x876800. That
most likely wipes the whole sector 0x876000-0x876FFF, secondary ring included
([doc 13 §2.1](13-verification.md)). SpO2 is always erased before this pass, so the only condition left is whether the
main sleep ring holds a record:
- main sleep holds a record: naps are wiped too;
- main sleep is empty: naps survive a wipe.

If the ROM instead refused unaligned erases, both sleep rings would survive. **[likely; not yet checked in the ROM
dump, see section 13]**

**Updates do not touch history or settings.**
- A legitimate DE5B OTA writes only the temp bank 0x84E000-0x871FFF. The bootloader erases only the app sectors the
  new image needs, never past 0x84A000.
- **Confirmed on the ring at steps 0 and 1** (vendor image, then a modified image): the full-flash dumps show the
  history rings and the FTL intact. Outside the app slot and the temp bank, the only changes were new FTL records
  (settings saved at the end of the OTA, section 5.2) and newly logged activity.
- Steps 1b, 2, 3 and 3b (including u1) used the same OTA path and bootloader. Only the app region was read back after
  them (phase A), so for those steps the history is kept by design, not by a dump comparison.
- A raw-flash command or the vendor receive overflow can still reach history and the FTL (table above).

## 11. Flash wear [likely]

- **HR.** Each auto-HR sample writes one byte into a 5-minute slot. If the interval is shorter than 5 minutes, or not
  a multiple of 5, two samples can land in the same slot. The second, different value forces a 4 KB
  erase-and-rewrite of the HR sector. It also clears the later slots of that day's record back to 0xFF.
- **SpO2.** Each SpO2 hour is written once.
- **Stress and temperature.** These are once per slot.
- **Activity.** Hourly entries are written once.
- **Sleep.** Every stored session costs a 4 KB erase-and-rewrite of sector 0x876000, even into a fresh slot. The
  reason is that the key is written before the 100-byte record that also contains it (section 3.3).
  **[confirmed, verifier]**
- **Exception: re-writing the same hour.** Hour entries are written again when the current hour is flushed at reboot
  and the hour later ends with different numbers. That costs a read-modify-write.

## 12. What this means for the app

1. **Send opcode `01` (local time) on every connect.** Nothing is measured or saved until the clock is valid, and a
   factory reset clears it.
2. **Settings persist only at the top of the hour.** After changing settings, read them back for display, but expect
   a reboot before :00 to undo them. Re-send the important settings on connect: monitors, auto-HR interval, goals and
   profile.
3. **Defaults have every monitor off** (0x208AB1 = 0x40). After a reset or a first boot, send `16`, `2C`, `36`, `38`
   and `3A` again.
4. **Use an auto-HR interval of at least 5 minutes, and a multiple of 5.**
5. **Activity from `43` is hourly.** The "quarter" byte is `hour*4`. Use byte 5 = 1 and treat calories as 0.01 kcal
   units and distance as metres (confirmed, [doc 13 §3.4](13-verification.md)).
6. **Sync SpO2 at least every 3 days, and naps and temperature at least every 7 days.** Main sleep older than 6 days
   can still be read with DE5B `11` (section 7). For other types, sync at least every 8 days.
7. **Opcode `15` needs no timezone correction.** Workout timestamps (DE5B `41` TLV 01, `77`, `73 07`) need `+28800`
   to get the local wall clock.
8. **Flag possible substituted values:**
   - HR 40-49 when the sensor says "low";
   - HR 95-104 at rest;
   - stress 30-49;
   - HRV 30-49 (all HRV is suspect);
   - temperature exactly 36.0/36.1 °C.
9. **Never send these outside a maintenance step.** The single forbidden list is the app spec (not published). The
   storage effects are:
   - `9c` (powers off; `9c 9c` also wipes all history) and `a1 01` (full history wipe), both section 10;
   - `ff 66 66 [66]` and `c6 6c` (factory reset, section 10);
   - `81` and DE5B `5a 02` with a changed MAC TLV: they rewrite the config sector, which is not power-safe (section
     9). `81` resets the ring and `5a 02` always reboots;
   - DE5B `5a 04`: clears the custom identity, effective at the next reboot ([doc 07 §12](07-ble.md));
   - DE5B `60`/`61`: raw flash erase/write. `60` never checks its end, so it can erase the history (section 10,
     [doc 17 §3](17-hardening.md));
   - `fe`: writes a fake sleep record into the sleep store (section 10, [doc 06 §6.7](06-accel.md)).
   - `7c` is harmless to storage in this build: stage 1 (0x82B778) only reads or stores the 12-byte user ID, and the
     reset path 0x82C51A is unreachable (section 10, [doc 02 §4](02-cmd-6e40.md), [doc 13 §2.3](13-verification.md)).
     It stays on the forbidden list.
10. **Expect empty replies:** `43 FF`, `15 FF`, `37 FF` and `39 FF` mean "no record for that day", not an error.
11. **Do not assume a factory reset clears sleep exactly.** Because of the unaligned-erase bug it most likely wipes
    main and nap sleep together when main sleep holds a record. Naps survive when main sleep is empty
    ([doc 13 §2.1](13-verification.md)). After a reset, drop sleep records dated before the reset. **[likely]**
12. **Temperature arrives as one DE5B `25` message per day.** Collect the messages until the day-0 message
    (`00 1E ...`), which is always last. Request at most 6 days: 7 can wrap the TX ring and return nothing
    ([doc 03 §4.3](03-bulk-de5b.md)). **[confirmed, verifier]**
13. **Request naps too** (DE5B `27` with byte 2 = 1). Valid sleeps of 180 min or less and a second night on the same
    day are stored only in the nap ring (section 4.2, [doc 06 §6.6](06-accel.md)).

## 13. Open questions

- ~~Where the FTL physically lives, and how it wear-levels~~: answered (section 2.1). It is at 0x84A000-0x84DFFF (4
  pages of 4 KB, one kept erased). Records are appended, the newest record wins, and garbage collection erases a page
  only after about 511 writes (seen on the ring).
- ~~What the 0x87A000-0x87AFFF gap is for~~: answered (section 2.1, [doc 15 §1.1](15-system-images.md)). It is spare
  and erased, with no reference in the app, ROM, ROM patch, stack or config. Candidate for longer history (R8).
- Whether ROM `rom_flash_erase` [rom_081a0] (wrapper 0x81A0 → driver erase 0x9FCE) aligns or rejects unaligned
  addresses. [Doc 13 §2.1](13-verification.md) narrows it: the app's own read-modify-write code treats it as a
  whole-sector erase (likely). The ROM-patch erase hook 0x8038ED in front of it checks only the flash range. **The ROM
  code is in the gate-3 dump**, a ring dump that is not published. It can be settled offline with
  `romdis.py <that file> 0x81a0` and `0x9fce` (see the tools notes, not published); no ring is needed.
- ~~Calorie and distance raw units~~: resolved ([doc 13 §3.2/3.4](13-verification.md)). The counters are cal and cm;
  `43` sends cal/10 (0.01 kcal) and metres.
- Meaning of `7B`, `3B`, `19`, `60` / `61`, and user_cfg fields 0x208AA8 and 0x208AB6-0x208ABA. (0x208B5E is the
  blood-sugar profile value: see 5.3.)
- Whether the secondary sleep ring (naps) is ever sent, apart from DE5B `27` with byte 2 = 1.
- ~~What 0x208C9C (the second mutex) protects.~~ Answered: it is the I2C bus mutex (100 ms timeout), used by the
  charger, accelerometer and VC30F register access.

## 14. Verification log (adversarial pass)

Each claim was re-checked against the Ghidra decompilation, the raw Thumb disassembly (`tools/disasm.py`,
`hexdump.py`) and, where possible, our capture database (opened read-only).

| # | Claim | Result |
|---|---|---|
| 1 | Descriptor table 0x845998-0x845A53 (base/size/erase/rec) | held (raw words match) |
| 2 | ring_find / ring_find_or_alloc / ring_write / ring_erase_unit algorithms | held. Added: allocation always takes the first empty slot from base, and on a mutex timeout the data is written over old bytes |
| 3 | ring_find_last behaviour and "set at boot for every ring" | **fixed**: it is called for 5 rings only, and its scan description was corrected |
| 4 | ring_erase_all bug | held in code. **Extended**: the main-sleep pass also inspects SpO2. The consequence for naps was reversed (section 10) |
| 5 | Retention 8-15 records (SpO2 16-31) | held. These are recorded days, not calendar days |
| 6 | Activity entry layout and the opcode 43 reply (BCD date, hour×4, cal×10 when byte 5 = 0) | held. **Fixed** the skip rule. The +8 meaning is now confirmed (active minutes) |
| 7 | Capture: hour 16 = 631 steps / 502 dist / 2124 cal | held (packet `43261130 4001 07 4c08 7702 f601`) |
| 8 | HR record and opcode 15 (946684800, 15 00 18 05, 15 FF) | held. **Fixed** the packet count and the capture example (the app sends the current time for today, not midnight) |
| 9 | hr_hist_write 10..190 and reader 40..220 | held |
| 10 | time_now_unix_cn = s2000 + 0x386CD300 (UTC+8), used only by the sport log | held (callers 0x83092E and 0x8309EC; inverse in 0x83124A) |
| 11 | Temperature encoding and the "day index ≠ 0" condition | **fixed**: 0x834EAA is the encoder, and the ≠ 0 test is on the value |
| 12 | DE5B 25 / 27 / 2A caps (7 / 6 / 2) | held. **Fixed** the DE5B 25 framing (one message per day) |
| 13 | Substituted values | held, with **added** conditions (sleep-state byte == 0 for HR; the no-result cases for HRV and stress; the wear-check window) |
| 14 | user_cfg defaults (0xCA, 5000, 300000, 3000, 120, 480, 0/30/170/65, 30, 0x40, 0xFB/2/0/0) | held (0x82754A) |
| 15 | Settings saved only at :00 or on a clean reboot, power-off or OTA finish, with the clock valid | held. user_cfg_save has only 3 callers |
| 16 | Version ≠ 5 → defaults + erase all history | held (0x829714 → 0x82754A) |
| 17 | factory_reset_wipe sequence | held (0x8276CE) |
| 18 | cfg_write_to_flash backup/erase/rewrite sequence | held (0x840738). It does not use flash_mutex |
| 19 | Sport log layout, magic 0x1951, cap 10, ≥ 60 s | held. **Added** the boot scan and the start-time repair |
| 20 | "flash_mutex guards all reads"; "creates both mutexes"; the 0x208C9C question | **fixed** (ring reads are direct XIP; three mutexes; 0x208C9C is the I2C mutex) |
| 21 | SpO2 record byte order "(min, max)" (section 4.3) | **fixed**: max comes first (`spo2_flush_hour` 0x834514 writes `spo2_hour_max` 0x20C0C4 then `spo2_hour_min` 0x20C0C5; `spo2_read_day` 0x83444A fills +4 = max, +5 = min) |
