# R06

**Status:** not started (hardware string unknown).

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r06-smart-ring](https://www.colmi.info/products/colmi-r06-smart-ring))
- One board known, hardware string not published.
- Bluetooth names: `R06_XXXX`
- Features: Aluminium or steel shell; IP68; STK8321 accelerometer, VC30F heart-rate sensor; BLE 5.0; HRV sync from firmware 1.00.06 (Gadgetbridge).

Worth knowing:

- Two owners flashed atc1441's R02 mod on R06 rings; the ring then calls itself R02.
- Whether later R06 batches moved to Realtek, as the R02 and R03 did, is unknown.

## Board: hardware string unknown

| | |
|---|---|
| Hardware string | unknown |
| Chip | BlueX RF03, confirmed |
| Firmware strings | `1.00.06` (short form from Gadgetbridge; the full string is not published) |
| This repo | not started |
| Progress | 0/10 |

- Official spec ("BlueX Micro", "RF03"), and the BlueX mod runs on it.

### Checklist

- [ ] **1. Hardware string known.** Not published. No public source quotes this board's hardware string.
- [ ] **2. Stock firmware file.**
- [ ] **3. Code mapped.**
- [ ] **4. Invented-data audit.**
- [ ] **5. Security audit.**
- [ ] **6. Hardened image.**
- [ ] **7. Honest-data image.**
- [ ] **8. Emulator tests.**
- [ ] **9. On a real ring.**
- [ ] **10. In build.py.**

### Others' public work

- **atc1441 (run by two R06 owners)** (shown): The R02 FasterRawValuesMOD runs on the R06. [Source](https://github.com/atc1441/ATC_RF03_Ring/issues/7)
- **halsbox** (shown): EvenFaster build for R02 / R06 BlueX rings. [Source](https://github.com/atc1441/ATC_RF03_Ring/issues/24)

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.info/products/colmi-r06-smart-ring](https://www.colmi.info/products/colmi-r06-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR06Coordinator.java)
- [gadgetbridge.org/gadgets/rings/yawell](https://gadgetbridge.org/gadgets/rings/yawell/)
- [github.com/atc1441/ATC_RF03_Ring/issues/7](https://github.com/atc1441/ATC_RF03_Ring/issues/7)
- [github.com/wrcrooks/Colmi-Smart-Ring-Tools](https://github.com/wrcrooks/Colmi-Smart-Ring-Tools)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
