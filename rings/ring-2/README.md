# Ring 2

**Status:** not started for `RT12CR2_V1.0`.

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.com/products/colmi-ring-2](https://www.colmi.com/products/colmi-ring-2))
- On colmi.com since June 2026. It has no R-number; no "R13" was found anywhere.
- Bluetooth names: Not found in any public source. Note that the stock R09 (RT09CR2) also advertises "COLMI Ring 2"; that name alone does not identify this ring.
- Features: Screen-free; Sleep, heart rate, SpO2 and cycle reminders; Designs Classic, Radiant, Ceramic; ST LIS2DW12 accelerometer (reported).

Worth knowing:

- Naming trap: open-ring calls its target "COLMI R09 ("COLMI Ring 2")", but the Ring 2 reports an RT12CR2 board, not an RT09 board (doc 18 §2.2). Do not merge the two.

## Board `RT12CR2_V1.0`

| | |
|---|---|
| Hardware string | `RT12CR2_V1.0` |
| Chip | Realtek RTL8762 family, reported |
| Firmware strings | `RT12CR2_1.00.00_260709`, `RT12CR2_1.00.02_260929` |
| This repo | not started |
| Progress | 1/10 |

- One source, from code analysis (covdetbaba).

### Checklist

- [x] **1. Hardware string known.** Reported in Hectrvictorious/the-landing PR #11 and covdetbaba's notes.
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

- **covdetbaba** (shown): Stages up to 1.01.15 flashed over the air, 12.5 to about 100 Hz with no samples missed, plus a stock-code recovery image. [Source](https://github.com/covdetbaba/modal-ring-android/blob/main/docs/FIRMWARE.md)

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.com/products/colmi-ring-2](https://www.colmi.com/products/colmi-ring-2)
- [colmi.com/pages/product-roadmap](https://www.colmi.com/pages/product-roadmap)
- [github.com/covdetbaba/modal-ring-android/blob/main/docs/FIRMWARE.md](https://github.com/covdetbaba/modal-ring-android/blob/main/docs/FIRMWARE.md)
- [github.com/gabrielbsandim/open-ring/blob/main/docs/protocols/realsil-colmi.md](https://github.com/gabrielbsandim/open-ring/blob/main/docs/protocols/realsil-colmi.md)
- [github.com/Hectrvictorious/the-landing/pull/11](https://github.com/Hectrvictorious/the-landing/pull/11)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
