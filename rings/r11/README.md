# R11

**Status:** not started (hardware string unknown).

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r11-smart-ring](https://www.colmi.info/products/colmi-r11-smart-ring))
- Little about its hardware is known and the reports conflict.
- Bluetooth names: `SMART_RING`. One report (PulseLoopAndroid PR #35), unconfirmed. Gadgetbridge's R11_XXXX / R11C_XXXX pattern belongs to the Yawell R11, probably a different ring.
- Features: Rotating (fidget) outer shell; No screen; STK8321 accelerometer, VC30F heart-rate sensor; BLE 5.0, IP68 and 5 ATM; 200 mAh charging case; Da Rings app (not QRing).

Worth knowing:

- Colmi lists the chip as "Realtek" with the model "AB2026", which does not follow Realtek's naming. Treat the chip as unknown.
- One owner's ring exposed the Colmi UART services with firmware RT02CR_3.12.00_251205 (an R02 string); another exposed only standard services. Both unconfirmed; an R02 string may mean a relabelled ring.
- Naming trap: Gadgetbridge's Yawell R11 (R11_ / R11C_) has a display and "mostly the same hardware as the Colmi R12". It is probably an R12-class ring, not this one (inference).

## Board: hardware string unknown

| | |
|---|---|
| Hardware string | unknown |
| Chip | unknown (Colmi lists "Realtek" and "AB2026") |
| Firmware strings | `RT02CR_3.12.00_251205` (one unit, unconfirmed) |
| This repo | not started |
| Progress | 0/10 |

- Colmi's two entries do not agree with Realtek's naming; not verified.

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

- [colmi.info/products/colmi-r11-smart-ring](https://www.colmi.info/products/colmi-r11-smart-ring)
- [github.com/foureight84/PulseLoopAndroid/pull/35](https://github.com/foureight84/PulseLoopAndroid/pull/35)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/YawellR11Coordinator.java)
- [gadgetbridge.org/gadgets/rings/yawell](https://gadgetbridge.org/gadgets/rings/yawell/)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
