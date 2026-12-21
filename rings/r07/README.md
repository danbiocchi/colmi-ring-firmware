# R07

**Status:** not started (hardware string unknown).

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r07-smart-ring](https://www.colmi.info/products/colmi-r07-smart-ring))
- Colmi's spec says it uses a JieLi chip, not BlueX or Realtek; nothing else confirms it.
- Bluetooth names: `COLMI R07_XXXX`
- Features: BLE 5.4; HX3918 heart-rate sensor, STK8321-W accelerometer; 200 mAh charging case; QRing app.

Worth knowing:

- If the chip is JieLi, none of the BlueX or Realtek work (this repo's or others') applies to it.
- Gadgetbridge calls it "the same hardware as the Colmi R02". That probably means the same protocol, not the same chip (inference).

## Board: hardware string unknown

| | |
|---|---|
| Hardware string | unknown |
| Chip | JieLi JL7073A, official |
| Firmware strings | not published |
| This repo | not started |
| Progress | 0/10 |

- Colmi's spec table only. No teardown or firmware string was found, and Colmi's tables contain errors.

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

- None found.

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.info/products/colmi-r07-smart-ring](https://www.colmi.info/products/colmi-r07-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR07Coordinator.java)
- [gadgetbridge.org/gadgets/rings/yawell](https://gadgetbridge.org/gadgets/rings/yawell/)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
